#!/usr/bin/env python3
"""
Control: Kafka (Amazon MSK) cluster is not publicly accessible.

Checks every MSK cluster in every enabled region:
  - SERVERLESS clusters can only be deployed within a VPC and have no
    public access option at all - automatically compliant.
  - PROVISIONED clusters must have
    BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess.Type == "DISABLED".
    A value of "SERVICE_PROVIDED_EIPS" means brokers are assigned public
    IPs and are reachable from the internet.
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


REQUIRED_PUBLIC_ACCESS_TYPE = "DISABLED"


def get_public_access_type(kafka, cluster_arn, provisioned_info):
    """
    Returns the PublicAccess.Type for a provisioned cluster. Falls back to a
    describe_cluster_v2 call if the value wasn't already present in the
    list_clusters_v2 response.
    """
    broker_info = provisioned_info.get("BrokerNodeGroupInfo", {})
    connectivity = broker_info.get("ConnectivityInfo", {})
    public_access = connectivity.get("PublicAccess", {})
    access_type = public_access.get("Type")

    if access_type:
        return access_type

    # Fallback: not all fields are guaranteed on the list response
    detail = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]
    broker_info = detail.get("Provisioned", {}).get("BrokerNodeGroupInfo", {})
    connectivity = broker_info.get("ConnectivityInfo", {})
    public_access = connectivity.get("PublicAccess", {})
    return public_access.get("Type", "DISABLED")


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

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")
            cluster_type = cluster.get("ClusterType", "UNKNOWN")

            # --- Serverless clusters have no public access option ---
            if cluster_type == "SERVERLESS":
                status = "COMPLIANT"
                compliant += 1
                evidence = "Cluster is Serverless - deployed within a VPC only, no public access option exists"
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            # --- Provisioned clusters: check public access setting ---
            try:
                provisioned = cluster.get("Provisioned", {})
                access_type = get_public_access_type(kafka, cluster_arn, provisioned)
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

            if access_type == REQUIRED_PUBLIC_ACCESS_TYPE:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Public access is disabled - brokers are not reachable from the internet"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"Public access is enabled (PublicAccess.Type = '{access_type}') - brokers have public IPs"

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
    filename = f"msk_not_publicly_accessible_{account_id}_{timestamp}.csv"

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
        description="Check MSK Kafka clusters are not publicly accessible."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "MSK - Kafka Cluster Is Not Publicly Accessible"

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