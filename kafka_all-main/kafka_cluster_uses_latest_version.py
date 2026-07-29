#!/usr/bin/env python3
"""
Control: MSK cluster uses the latest Kafka version, or is Serverless with an
AWS-managed version.

Checks every MSK cluster in every enabled region:
  - SERVERLESS clusters have their Kafka version fully managed by AWS and
    are automatically compliant.
  - PROVISIONED clusters must be running the latest ACTIVE Kafka version
    available in that region, per kafka:list_kafka_versions.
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


def parse_version(version_str):
    """
    Parses a Kafka version string like '3.5.1' or '2.8.1.tiered' into a
    numeric tuple (3, 5, 1) for comparison, ignoring any non-numeric suffix.
    """
    nums = []
    for part in version_str.split("."):
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits == "":
            break
        nums.append(int(digits))
    return tuple(nums)


def get_latest_active_version(kafka):
    """Returns the highest ACTIVE Kafka version string available in the region."""
    versions = []
    next_token = None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        response = kafka.list_kafka_versions(**kwargs)
        versions.extend(response.get("KafkaVersions", []))
        next_token = response.get("NextToken")
        if not next_token:
            break

    active_versions = [
        v.get("Version") for v in versions
        if v.get("Status") == "ACTIVE" and v.get("Version")
    ]
    if not active_versions:
        return None

    return max(active_versions, key=parse_version)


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

        if not clusters:
            continue

        # --- Determine the latest active version once per region ---
        try:
            latest_version = get_latest_active_version(kafka)
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += len(clusters)
            for cluster in clusters:
                results.append({
                    "Region": region,
                    "ClusterName": cluster.get("ClusterName", "N/A"),
                    "ClusterArn": cluster.get("ClusterArn", "N/A"),
                    "Status": "SKIPPED",
                    "Evidence": f"Could not determine latest Kafka version: {evidence}"
                })
            continue

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")
            cluster_type = cluster.get("ClusterType", "UNKNOWN")

            # --- Serverless clusters: AWS-managed version, always compliant ---
            if cluster_type == "SERVERLESS":
                status = "COMPLIANT"
                compliant += 1
                evidence = "Cluster is Serverless - Kafka version is fully managed by AWS"
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            # --- Provisioned clusters: compare current vs latest active version ---
            provisioned = cluster.get("Provisioned", {})
            current_version = provisioned.get("CurrentBrokerSoftwareInfo", {}).get("KafkaVersion")

            if not current_version:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": "SKIPPED",
                    "Evidence": "Could not determine current Kafka version for this cluster"
                })
                continue

            if not latest_version:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": "SKIPPED",
                    "Evidence": "No ACTIVE Kafka versions returned for this region - cannot determine latest"
                })
                continue

            if parse_version(current_version) >= parse_version(latest_version):
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Running the latest Kafka version ({current_version})"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"Running Kafka version {current_version}, latest available is {latest_version}"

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
    filename = f"msk_latest_kafka_version_{account_id}_{timestamp}.csv"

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
        description="Check MSK Kafka clusters run the latest Kafka version, or are Serverless."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "MSK - Kafka Cluster Uses Latest Kafka Version or Is Serverless"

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