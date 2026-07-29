#!/usr/bin/env python3
"""
CONTROL: EKS Cluster Kubernetes Secrets Encryption Enabled
Checks every EKS cluster in every enabled region for envelope encryption
of Kubernetes Secrets via cluster.encryptionConfig (KMS-backed).

A cluster is COMPLIANT if encryptionConfig contains at least one entry
whose "resources" list includes "secrets" AND has a non-empty KMS key ARN.
"""
import argparse
import csv
from datetime import datetime

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "EKS Cluster Kubernetes Secrets Encryption Enabled"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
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
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError) -> str:
    """Map a boto3 ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - missing IAM permissions",
        "UnauthorizedOperation": "Access denied - missing IAM permissions",
        "AccessDenied": "Access denied - missing IAM permissions",
        "ThrottlingException": "API throttled by AWS - retry later",
        "Throttling": "API throttled by AWS - retry later",
        "ResourceNotFoundException": "Resource not found (may have been deleted mid-scan)",
        "OptInRequired": "Region not opted in for this account",
        "InvalidClientTokenId": "Invalid/expired credentials for this region",
        "ExpiredTokenException": "Session token expired",
    }
    return f"{code}: {reasons.get(code, e.response.get('Error', {}).get('Message', str(e)))}"


def evaluate_secrets_encryption(encryption_config: list):
    """
    Returns (is_compliant, evidence) based on cluster.encryptionConfig.
    Each entry looks like:
      {"resources": ["secrets"], "provider": {"keyArn": "arn:aws:kms:..."}}
    """
    if not encryption_config:
        return False, "No encryptionConfig present on cluster - secrets encryption was never enabled"

    for entry in encryption_config:
        resources = entry.get("resources", [])
        key_arn = entry.get("provider", {}).get("keyArn", "")
        if "secrets" in resources and key_arn:
            return True, f"Secrets encryption enabled using KMS key: {key_arn}"

    return False, "encryptionConfig present but does not cover 'secrets' resource (or missing KMS key ARN)"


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

    print(f"\n[*] Account: {account_id}")
    print(f"[*] Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            eks = session.client("eks", region_name=region)
            paginator = eks.get_paginator("list_clusters")
            cluster_names = []
            for page in paginator.paginate():
                cluster_names.extend(page.get("clusters", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not cluster_names:
            continue  # nothing to check in this region; not a skip, just empty

        for name in cluster_names:
            total_checked += 1
            try:
                desc = eks.describe_cluster(name=name)["cluster"]
                cluster_arn = desc.get("arn", f"arn:aws:eks:{region}:{account_id}:cluster/{name}")
                encryption_config = desc.get("encryptionConfig", [])

                is_compliant, evidence = evaluate_secrets_encryption(encryption_config)

                if is_compliant:
                    status = "COMPLIANT"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1

                results.append({
                    "Region": region,
                    "ClusterName": name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence,
                })

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "ClusterName": name,
                    "ClusterArn": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"eks_secrets_encryption_{account_id}_{timestamp}.csv"
    fieldnames = ["Region", "ClusterName", "ClusterArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="EKS Cluster Kubernetes Secrets Encryption Enabled Control")
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print("=" * 60)

    try:
        session = get_session(args.role_arn)
    except (ClientError, NoCredentialsError) as e:
        print(f"[!] Failed to establish AWS session: {e}")
        return

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    csv_file = write_csv(results, account_id)

    if total_checked == 0:
        overall = "INSUFFICIENT_DATA"
    elif non_compliant == 0:
        overall = "COMPLIANT"
    else:
        overall = "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL NAME:        {CONTROL_NAME}")
    print(f"ACCOUNT:             {account_id}")
    print(f"TOTAL CHECKED:       {total_checked}")
    print(f"COMPLIANT:           {compliant}")
    print(f"NON-COMPLIANT:       {non_compliant}")
    print(f"SKIPPED:             {skipped}")
    print(f"OVERALL STATUS:      {overall}")
    print(f"CSV GENERATED:       {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()