#!/usr/bin/env python3
"""
Control: DAX Cluster Multi-AZ Node Distribution
Checks that every DynamoDB Accelerator (DAX) cluster has its nodes spread
across more than one Availability Zone (true Multi-AZ resilience).
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "DAX Cluster Multi-AZ Node Distribution"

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
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError):
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied for DAX API in this region",
        "UnauthorizedOperation": "Not authorized to call DAX API in this region",
        "ClusterNotFoundFault": "Cluster not found (may have been deleted mid-scan)",
        "InvalidClientTokenId": "Invalid credentials for this region",
        "OptInRequired": "Region requires opt-in / DAX not enabled here",
        "ThrottlingException": "Request throttled by DAX API",
    }
    return reasons.get(code, f"AWS error: {code}")


def evaluate_cluster_az_distribution(cluster):
    """
    Core control logic.
    Returns (status, evidence, az_list, node_count)
    """
    nodes = cluster.get("Nodes", [])
    node_count = len(nodes)

    if node_count == 0:
        return "SKIPPED", "Cluster has no node data available (likely creating/deleting)", [], 0

    az_list = sorted({n.get("AvailabilityZone", "Unknown") for n in nodes})
    distinct_az_count = len(az_list)

    if node_count == 1:
        return (
            "NON_COMPLIANT",
            f"Single-node cluster ({az_list[0]}) - no AZ redundancy",
            az_list,
            node_count,
        )

    if distinct_az_count >= 2:
        return (
            "COMPLIANT",
            f"{node_count} nodes spread across {distinct_az_count} AZs: {', '.join(az_list)}",
            az_list,
            node_count,
        )

    return (
        "NON_COMPLIANT",
        f"{node_count} nodes but all in single AZ: {az_list[0]}",
        az_list,
        node_count,
    )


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
            client = session.client("dax", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "NodeCount": "N/A",
                "AvailabilityZones": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not create DAX client: {e}",
            })
            continue

        try:
            paginator = client.get_paginator("describe_clusters")
            clusters = []
            for page in paginator.paginate():
                clusters.extend(page.get("Clusters", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "NodeCount": "N/A",
                "AvailabilityZones": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not clusters:
            continue  # no DAX clusters in this region, nothing to report

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")

            try:
                status, evidence, az_list, node_count = evaluate_cluster_az_distribution(cluster)
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating cluster: {e}"
                az_list, node_count = [], "N/A"

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Account": account_id,
                "Region": region,
                "ClusterName": cluster_name,
                "ClusterArn": cluster_arn,
                "NodeCount": node_count,
                "AvailabilityZones": ", ".join(az_list) if az_list else "N/A",
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"dax_multi_az_control_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ClusterName", "ClusterArn",
        "NodeCount", "AvailabilityZones", "Status", "Evidence",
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
    parser = argparse.ArgumentParser(description="DAX Cluster Multi-AZ Node Distribution Control")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()