#!/usr/bin/env python3
"""
Control  : Neptune cluster storage is encrypted at rest
Rationale: When Neptune cluster storage encryption is enabled, all data stored
           in the cluster — including the underlying storage, automated backups,
           snapshots, and read replicas — is encrypted using AWS KMS. Without
           encryption, storage-layer access (e.g. disk theft, unauthorised
           snapshot sharing) exposes raw graph data. All Neptune clusters must
           have StorageEncrypted=true.

How AWS exposes this (the ONLY authoritative field):
  Client : boto3.client('neptune')   ← NOT 'rds'
  API    : describe_db_clusters (paginated)
  Field  : cluster["StorageEncrypted"]  (bool, directly on cluster object)

CRITICAL design facts:

1. neptune client, NOT rds:
   Using boto3.client('rds') will mix Neptune clusters with Aurora/RDS clusters
   in the results. The Neptune client scopes results to Neptune only and is
   the correct approach for this control.

2. StorageEncrypted is directly on the cluster object — no nesting:
   Unlike some other services where the field is inside a nested config block,
   Neptune cluster objects expose StorageEncrypted at the top level.
   cluster.get("StorageEncrypted", False) is the correct read.

3. Do NOT use KmsKeyId to infer encryption status:
   KmsKeyId may be absent even on encrypted clusters when using the
   AWS-managed default key (aws/rds). KmsKeyId is populated only when a
   customer-managed KMS key was explicitly specified. Using
   bool(cluster.get("KmsKeyId")) → marks all clusters using AWS-managed
   key as NON_COMPLIANT → massive false positives.

4. Encryption is immutable — set only at cluster creation:
   AWS explicitly states: "You cannot convert an unencrypted Neptune DB Cluster
   to an encrypted one." The console enforces encryption on new clusters.
   The CLI/SDK still allows creating unencrypted clusters for compatibility.
   Remediation: take snapshot → copy snapshot with KMS key → restore new
   cluster from encrypted snapshot → migrate data → delete old cluster.

5. Special cluster status — inaccessible-encryption-credentials:
   When Neptune loses access to the KMS key (key deleted/disabled/revoked),
   the cluster enters 'inaccessible-encryption-credentials' state.
   The cluster WAS encrypted (StorageEncrypted=True) but is now unusable.
   This is a SEPARATE finding — the cluster is still counted as having
   encryption enabled but a critical KMS issue is surfaced in evidence.

Cluster statuses evaluated vs skipped:
  available / stopped / stopping / starting → evaluate StorageEncrypted
  creating / deleting / failing-over / restoring / migration-failed → SKIP
  inaccessible-encryption-credentials →
      evaluate (StorageEncrypted=True but KMS issue — surface in evidence)
  inaccessible-encryption-credentials-recoverable →
      evaluate (same as above but AWS is recovering)
"""

import boto3
import argparse
import csv
import sys
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        sts   = base.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="neptune-cluster-encryption-audit"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================

def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# CONSTANTS
# ==================================================

# Cluster statuses where StorageEncrypted is readable and evaluation is valid
_EVALUABLE_STATUSES = {
    "available",
    "stopped",
    "stopping",
    "starting",
    "modifying",
    "upgrading",
    "inaccessible-encryption-credentials",
    "inaccessible-encryption-credentials-recoverable",
}

# Cluster statuses where evaluation is not meaningful (transient / broken)
_SKIP_STATUSES = {
    "creating",
    "deleting",
    "failing-over",
    "restoring",
    "migration-failed",
    "cloning-failed",
    "renaming",
}

# Statuses that indicate a KMS key access problem — still evaluate but flag
_KMS_ISSUE_STATUSES = {
    "inaccessible-encryption-credentials",
    "inaccessible-encryption-credentials-recoverable",
}


# ==================================================
# ERROR HANDLING  –  compact, code-aware
# ==================================================

_ERROR_REASONS = {
    "AccessDenied":                "Access denied",
    "AccessDeniedException":       "Access denied",
    "AuthFailure":                 "Authentication failure",
    "UnauthorizedOperation":       "Unauthorized operation",
    "InvalidClientTokenId":        "Invalid credentials / token",
    "OptInRequired":               "Region not opted-in",
    "RequestExpired":              "Request expired – check system clock",
    "Throttling":                  "API throttled – retry later",
    "ServiceUnavailableException": "Service temporarily unavailable",
}

def _skipped_row(region, cluster_id, cluster_arn,
                 cluster_status, storage_encrypted, kms_key_id, reason):
    return {
        "Region":           region,
        "ClusterId":        cluster_id,
        "ClusterArn":       cluster_arn,
        "ClusterStatus":    cluster_status,
        "StorageEncrypted": storage_encrypted,
        "KmsKeyId":         kms_key_id,
        "MultiAZ":          "N/A",
        "EngineVersion":    "N/A",
        "Status":           "SKIPPED",
        "Evidence":         reason,
    }

def client_error_row(e: ClientError, region):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, "N/A", "N/A", "N/A", "N/A", "N/A", reason)


# ==================================================
# HELPERS
# ==================================================

def _get_cluster_name(cluster: dict) -> str:
    """Extract Name tag if present."""
    for tag in cluster.get("TagList", []):
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            # CRITICAL: use 'neptune' client, NOT 'rds'
            client    = session.client("neptune", region_name=region)
            paginator = client.get_paginator("describe_db_clusters")
            clusters  = [
                c
                for page in paginator.paginate()
                for c in page.get("DBClusters", [])
            ]
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        if not clusters:
            continue  # No Neptune clusters in this region

        for cluster in tqdm(clusters, desc=f"  {region}",
                            unit="cluster", leave=False):
            cluster_id     = cluster.get("DBClusterIdentifier", "N/A")
            cluster_arn    = cluster.get("DBClusterArn",         "N/A")
            cluster_status = cluster.get("Status",               "unknown")
            engine_version = cluster.get("EngineVersion",        "N/A")
            multi_az       = str(cluster.get("MultiAZ",          False))
            kms_key_id     = cluster.get("KmsKeyId",             "")
            name           = _get_cluster_name(cluster)
            label          = f"'{cluster_id}'" + (f" (Name: {name})" if name else "")

            # ── Skip clusters in non-evaluable transient states ───────────────
            if cluster_status in _SKIP_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn,
                    cluster_status, "N/A", "N/A",
                    f"Cluster in non-evaluable state: '{cluster_status}'"
                ))
                continue

            # ── Skip unknown states defensively ───────────────────────────────
            if cluster_status not in _EVALUABLE_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn,
                    cluster_status, "N/A", "N/A",
                    f"Cluster has unrecognised status: '{cluster_status}' – "
                    f"manual review required"
                ))
                continue

            # ── CORE COMPLIANCE CHECK ─────────────────────────────────────────
            # StorageEncrypted is the ONLY authoritative field.
            # It is a direct boolean on the cluster object — no nesting.
            #
            # WRONG approach 1: using 'rds' client → mixes Neptune with Aurora
            # WRONG approach 2: bool(cluster.get("KmsKeyId")) → returns False
            #   for clusters encrypted with the AWS-managed key (aws/rds) since
            #   KmsKeyId is absent when no customer-managed key was specified
            #   → every AWS-managed-key encrypted cluster marked NON_COMPLIANT
            storage_encrypted = cluster.get("StorageEncrypted", False)
            total_checked += 1

            # Detect KMS access issue — cluster is encrypted but key is gone
            kms_issue = cluster_status in _KMS_ISSUE_STATUSES

            if storage_encrypted:
                compliant += 1
                status    = "COMPLIANT"
                kms_note  = (
                    f"KMS key: {kms_key_id}"
                    if kms_key_id
                    else "KMS key: AWS managed key (aws/rds)"
                )
                if kms_issue:
                    # Encrypted but key is inaccessible — add critical warning
                    evidence = (
                        f"Neptune cluster {label} has StorageEncrypted=true "
                        f"({kms_note}). However, the cluster is in status "
                        f"'{cluster_status}' indicating the KMS key is "
                        f"inaccessible (deleted/disabled/revoked). The cluster "
                        f"is unusable until KMS access is restored. This is a "
                        f"CRITICAL operational issue requiring immediate action."
                    )
                else:
                    evidence = (
                        f"Neptune cluster {label} storage is encrypted at rest. "
                        f"{kms_note}. Engine version: {engine_version}. "
                        f"Multi-AZ: {multi_az}."
                    )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Neptune cluster {label} storage is NOT encrypted at rest "
                    f"(StorageEncrypted=False). All data on disk — including "
                    f"automated backups, snapshots, and read replicas — is "
                    f"unencrypted. Engine version: {engine_version}. "
                    f"Note: encryption cannot be enabled on an existing Neptune "
                    f"cluster. Remediation: "
                    f"(1) take a snapshot of the cluster, "
                    f"(2) copy the snapshot specifying a KMS key "
                    f"(aws neptune copy-db-cluster-snapshot --kms-key-id <key>), "
                    f"(3) restore a new cluster from the encrypted snapshot, "
                    f"(4) migrate data, "
                    f"(5) delete the unencrypted original cluster."
                )

            results.append({
                "Region":           region,
                "ClusterId":        cluster_id,
                "ClusterArn":       cluster_arn,
                "ClusterStatus":    cluster_status,
                "StorageEncrypted": str(storage_encrypted),
                "KmsKeyId":         kms_key_id or "AWS-managed (aws/rds)",
                "MultiAZ":          multi_az,
                "EngineVersion":    engine_version,
                "Status":           status,
                "Evidence":         evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"neptune_cluster_encryption_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "ClusterId", "ClusterArn",
        "ClusterStatus", "StorageEncrypted", "KmsKeyId",
        "MultiAZ", "EngineVersion", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check Neptune cluster storage is encrypted at rest"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 58)
    print("CONTROL : Neptune Cluster Storage Encrypted at Rest")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 58)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 58)
    print("SUMMARY")
    print("=" * 58)
    print(f"  Control        : Neptune Cluster Storage Encrypted at Rest")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 58 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()