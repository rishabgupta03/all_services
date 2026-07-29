#!/usr/bin/env python3
"""
Control : Redshift cluster is encrypted at rest

Logic   :
  For every Redshift cluster in every enabled region,
  Encrypted must be True.

  Encrypted = True  → COMPLIANT   ✅
  Encrypted = False → NON_COMPLIANT ❌

  Encryption type context (surfaced in evidence and CSV):
    Encrypted=True  + KmsKeyId present  → encrypted with CMK (Customer KMS key)
    Encrypted=True  + KmsKeyId absent   → encrypted with AWS-managed key
    Encrypted=False + KmsKeyId absent   → not encrypted at all

  Note: AWS changed the Redshift default to encrypted in early 2025.
  Older clusters created before this change may still be unencrypted.
  This control catches those legacy unencrypted clusters.

  Single step — Encrypted and KmsKeyId are directly in describe_clusters
  response. No secondary API call needed.
  Clusters in 'deleting' or 'deleted' state are SKIPPED.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Redshift cluster is encrypted at rest"
SKIP_STATES  = {"deleting", "deleted"}


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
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
# HELPERS
# ==================================================
def list_all_clusters(client):
    """Paginate describe_clusters and return all cluster dicts."""
    clusters  = []
    paginator = client.get_paginator("describe_clusters")
    for page in paginator.paginate():
        clusters.extend(page.get("Clusters", []))
    return clusters


def encryption_type(encrypted, kms_key_id):
    """Return human-readable encryption type string."""
    if not encrypted:
        return "NONE"
    if kms_key_id:
        return f"KMS-CMK ({kms_key_id})"
    return "AWS-MANAGED-KEY"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client   = session.client("redshift", region_name=region)
            clusters = list_all_clusters(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not clusters:
            continue

        for cluster in tqdm(clusters, desc=f"  {region}", leave=False):
            cluster_id    = cluster.get("ClusterIdentifier", "N/A")
            cluster_state = cluster.get("ClusterStatus", "N/A")
            node_type     = cluster.get("NodeType", "N/A")
            num_nodes     = cluster.get("NumberOfNodes", "N/A")
            cluster_ver   = cluster.get("ClusterVersion", "N/A")
            encrypted     = cluster.get("Encrypted", False)
            kms_key_id    = cluster.get("KmsKeyId", "")
            cluster_arn   = (
                f"arn:aws:redshift:{region}:{account_id}"
                f":cluster:{cluster_id}"
            )
            enc_type      = encryption_type(encrypted, kms_key_id)

            # Skip clusters being deleted
            if cluster_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, str(encrypted),
                    kms_key_id or "N/A", enc_type,
                    "SKIPPED",
                    f"Cluster is in '{cluster_state}' state — skipping.",
                ))
                continue

            total_checked += 1

            if encrypted:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Cluster '{cluster_id}' is encrypted at rest "
                    f"(state: {cluster_state}, version: {cluster_ver}, "
                    f"node: {node_type} x{num_nodes}). "
                    f"Encryption type: {enc_type}. "
                    "All data on disk and backups in S3 are protected "
                    "with AES-256 encryption."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Cluster '{cluster_id}' is NOT encrypted at rest "
                    f"(state: {cluster_state}, version: {cluster_ver}, "
                    f"node: {node_type} x{num_nodes}). "
                    "Data on disk and S3 backups are unprotected. "
                    "Enable encryption by modifying the cluster — "
                    "Redshift will migrate data to a new encrypted cluster "
                    "automatically (cluster will be read-only during migration). "
                    "Note: clusters created before early 2025 may be "
                    "unencrypted as encryption was not the default then."
                )

            results.append(_row(
                account_id, region, cluster_id, cluster_arn,
                cluster_state, str(encrypted),
                kms_key_id or "N/A", enc_type,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, cluster_id, cluster_arn,
         cluster_state, encrypted, kms_key_id,
         enc_type, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "ClusterIdentifier": cluster_id,
        "ResourceArn":      cluster_arn,
        "ClusterState":     cluster_state,
        "Encrypted":        encrypted,
        "KmsKeyId":         kms_key_id,
        "EncryptionType":   enc_type,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"redshift_cluster_encrypted_at_rest_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ClusterIdentifier", "ResourceArn",
        "ClusterState", "Encrypted", "KmsKeyId",
        "EncryptionType", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: Redshift cluster is encrypted at rest"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()