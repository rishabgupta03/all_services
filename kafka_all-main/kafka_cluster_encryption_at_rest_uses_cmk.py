#!/usr/bin/env python3
"""
Control: Kafka (Amazon MSK) cluster has encryption at rest enabled with a
customer managed key (CMK), or is Serverless.

Checks every MSK cluster in every enabled region:
  - SERVERLESS clusters are automatically compliant (AWS fully manages
    encryption for them; there is no dedicated data-volume KMS key to
    configure).
  - PROVISIONED clusters must use a customer managed KMS key
    (KeyManager == "CUSTOMER") for EncryptionAtRest.DataVolumeKMSKeyId.
    Clusters using the AWS-owned/managed default key are non-compliant.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


def get_key_manager(kms, key_id):
    """Returns 'CUSTOMER', 'AWS', or None if lookup fails."""
    detail = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    return detail.get("KeyManager")


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            kafka = session.client("kafka", region_name=region)
            kms = session.client("kms", region_name=region)
            paginator = kafka.get_paginator("list_clusters_v2")
            clusters = []
            for page in paginator.paginate():
                clusters.extend(page.get("ClusterInfoList", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")
            cluster_type = cluster.get("ClusterType", "UNKNOWN")

            # --- Serverless clusters are automatically compliant ---
            if cluster_type == "SERVERLESS":
                status = "COMPLIANT"
                compliant += 1
                evidence = "Cluster is Serverless - encryption at rest is fully managed by AWS"
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            # --- Provisioned clusters: check the data volume KMS key ---
            provisioned = cluster.get("Provisioned", {})
            encryption_info = provisioned.get("EncryptionInfo", {})
            encryption_at_rest = encryption_info.get("EncryptionAtRest", {})
            kms_key_id = encryption_at_rest.get("DataVolumeKMSKeyId")

            if not kms_key_id:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "No customer managed KMS key configured for data volume encryption"
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            try:
                key_manager = get_key_manager(kms, kms_key_id)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            if key_manager == "CUSTOMER":
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Encrypted at rest with customer managed key: {kms_key_id}"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"Encrypted at rest with an AWS-managed key ({key_manager}), not a customer managed key: {kms_key_id}"

            results.append({
                "Region": region,
                "ClusterName": cluster_name,
                "ClusterArn": cluster_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"msk_cmk_encryption_at_rest_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ClusterName", "ClusterArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ClusterName": row["ClusterName"],
                "ClusterArn": row["ClusterArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check MSK Kafka clusters use a customer managed KMS key for encryption at rest, or are Serverless."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "MSK - Kafka Cluster Encrypted at Rest With CMK or Serverless"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()