#!/usr/bin/env python3
"""
Control  : Neptune DB cluster snapshots are encrypted at rest
Rationale: An unencrypted Neptune cluster snapshot exposes a full copy of your
           graph database outside the cluster. If the snapshot is shared or
           accessed by an unauthorised principal, the data is readable without
           any KMS decryption. All snapshots must be encrypted at rest.

How AWS exposes this (the ONLY authoritative field):
  Client : boto3.client('neptune')   ← NOT 'rds' — Neptune has its own client
  API    : describe_db_cluster_snapshots (paginated via Marker)
  Field  : StorageEncrypted (bool) on each DBClusterSnapshot object

CRITICAL design facts:

1. Neptune uses 'neptune' client, NOT 'rds':
   A wrong script using boto3.client('rds') will return RDS/Aurora snapshots
   alongside Neptune ones (since they share the same underlying describe API
   namespace in RDS), which produces mixed results and incorrect evidence.
   Neptune has its own dedicated client that scopes results correctly.

2. The field is StorageEncrypted, NOT Encrypted:
   Neptune cluster snapshots use StorageEncrypted (bool).
   RDS instance snapshots use Encrypted (bool).
   Using the wrong field on Neptune snapshots returns None/False always
   → every snapshot marked NON_COMPLIANT regardless of reality.

3. Neptune only has cluster-level snapshots — NO instance-level snapshots:
   Unlike RDS which has both describe_db_snapshots (instance) and
   describe_db_cluster_snapshots (cluster), Neptune only has cluster snapshots.
   A wrong script that also calls describe_db_snapshots for Neptune will
   either crash or return empty results.

4. Snapshot type scoping:
   Without SnapshotType, the API returns both 'automated' and 'manual' — both
   are evaluated (own-account snapshots the customer is responsible for).
   'shared' and 'public' snapshots from other accounts are excluded by default
   (IncludeShared=False, IncludePublic=False) — those are not this account's
   responsibility to encrypt.

5. Encryption is immutable — set at cluster creation:
   A Neptune cluster snapshot inherits the encryption state of its source
   cluster. You cannot encrypt an existing unencrypted snapshot in-place.
   Remediation requires: create encrypted cluster → migrate data →
   take new snapshot → delete unencrypted original.
   This must be stated clearly in the evidence.

Snapshot statuses evaluated:
  available → evaluate StorageEncrypted
  copying   → SKIP (not yet complete, state not final)
  creating  → SKIP (not yet complete)
  Any other → SKIP defensively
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
            RoleSessionName="neptune-snapshot-encryption-audit"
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

# Only snapshots in 'available' status should be evaluated
_EVALUABLE_STATUSES = {"available"}

# Statuses where snapshot is not yet complete — skip cleanly
_SKIP_STATUSES = {"copying", "creating"}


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

def _skipped_row(region, snap_id, snap_arn, snap_type,
                 cluster_id, snap_status, reason):
    return {
        "Region":          region,
        "SnapshotId":      snap_id,
        "SnapshotArn":     snap_arn,
        "SnapshotType":    snap_type,
        "ClusterId":       cluster_id,
        "SnapshotStatus":  snap_status,
        "StorageEncrypted":"N/A",
        "KmsKeyId":        "N/A",
        "Status":          "SKIPPED",
        "Evidence":        reason,
    }

def client_error_row(e: ClientError, region):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, "N/A", "N/A", "N/A", "N/A", "N/A", reason)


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
            # Neptune has its own boto3 client that scopes snapshots correctly
            client    = session.client("neptune", region_name=region)
            paginator = client.get_paginator("describe_db_cluster_snapshots")

            # Default (no SnapshotType param) returns automated + manual.
            # IncludeShared=False (default) and IncludePublic=False (default)
            # correctly exclude snapshots from other accounts.
            snapshots = [
                snap
                for page in paginator.paginate()
                for snap in page.get("DBClusterSnapshots", [])
            ]
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        if not snapshots:
            continue  # No Neptune snapshots in this region

        for snap in tqdm(snapshots, desc=f"  {region}",
                         unit="snap", leave=False):
            snap_id     = snap.get("DBClusterSnapshotIdentifier", "N/A")
            snap_arn    = snap.get("DBClusterSnapshotArn",         "N/A")
            snap_type   = snap.get("SnapshotType",                 "N/A")
            cluster_id  = snap.get("DBClusterIdentifier",          "N/A")
            snap_status = snap.get("Status",                       "N/A")
            kms_key_id  = snap.get("KmsKeyId",                     "")

            # ── Skip snapshots in non-stable states ───────────────────────────
            if snap_status in _SKIP_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, snap_id, snap_arn, snap_type, cluster_id,
                    snap_status,
                    f"Snapshot in non-evaluable state: '{snap_status}' – "
                    f"encryption status cannot be determined until 'available'"
                ))
                continue

            if snap_status not in _EVALUABLE_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, snap_id, snap_arn, snap_type, cluster_id,
                    snap_status,
                    f"Snapshot has unrecognised status: '{snap_status}' – "
                    f"manual review required"
                ))
                continue

            # ── CORE COMPLIANCE CHECK ─────────────────────────────────────────
            # StorageEncrypted is the ONLY authoritative field for Neptune
            # cluster snapshot encryption. It is a direct boolean on the
            # DBClusterSnapshot object.
            #
            # Wrong approaches seen in failing scripts:
            #   1. Using boto3.client('rds') → mixes Neptune with RDS/Aurora
            #   2. Reading snap.get("Encrypted") → wrong field name for cluster
            #      snapshots; Encrypted belongs to RDS instance snapshots only
            #   3. Calling describe_db_snapshots → Neptune has no instance
            #      snapshots; this returns empty or errors
            #   4. Checking KmsKeyId for non-empty → an encrypted snapshot
            #      using the AWS managed key may have KmsKeyId set to the key
            #      ARN, but StorageEncrypted is the ground truth boolean
            storage_encrypted = snap.get("StorageEncrypted", False)
            total_checked += 1

            if storage_encrypted:
                compliant += 1
                status   = "COMPLIANT"
                kms_note = (
                    f"KMS key: {kms_key_id}"
                    if kms_key_id
                    else "KMS key: AWS managed key (no explicit KmsKeyId)"
                )
                evidence = (
                    f"Neptune cluster snapshot '{snap_id}' (type: {snap_type}) "
                    f"for cluster '{cluster_id}' is encrypted at rest. {kms_note}."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Neptune cluster snapshot '{snap_id}' (type: {snap_type}) "
                    f"for cluster '{cluster_id}' is NOT encrypted at rest "
                    f"(StorageEncrypted=False). "
                    f"Note: encryption is set at Neptune cluster creation time "
                    f"and is immutable — you cannot encrypt an existing "
                    f"unencrypted snapshot in-place. "
                    f"Remediation: create a new Neptune cluster with "
                    f"StorageEncrypted=true, migrate the data, create a new "
                    f"encrypted snapshot, and delete the unencrypted original."
                )

            results.append({
                "Region":           region,
                "SnapshotId":       snap_id,
                "SnapshotArn":      snap_arn,
                "SnapshotType":     snap_type,
                "ClusterId":        cluster_id,
                "SnapshotStatus":   snap_status,
                "StorageEncrypted": str(storage_encrypted),
                "KmsKeyId":         kms_key_id or "",
                "Status":           status,
                "Evidence":         evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"neptune_snapshot_encryption_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "SnapshotId", "SnapshotArn",
        "SnapshotType", "ClusterId", "SnapshotStatus",
        "StorageEncrypted", "KmsKeyId", "Status", "Evidence",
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
        description="Check Neptune DB cluster snapshots are encrypted at rest"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 58)
    print("CONTROL : Neptune DB Cluster Snapshot Encrypted at Rest")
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
    print(f"  Control        : Neptune DB Cluster Snapshot Encrypted at Rest")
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