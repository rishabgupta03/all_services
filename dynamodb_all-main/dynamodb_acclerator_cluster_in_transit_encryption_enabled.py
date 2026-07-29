#!/usr/bin/env python3
"""
Control: DynamoDB DAX Cluster Has Encryption In Transit Enabled
Checks every DAX (DynamoDB Accelerator) cluster in every enabled region
for the "ClusterEndpointEncryptionType" field, which is DAX's encryption
IN TRANSIT setting (TLS between your application and the DAX cluster).

This is a DIFFERENT setting from encryption at rest (SSEDescription) -
a cluster can have one without the other. Like encryption at rest,
encryption in transit can only be set at cluster creation time and
cannot be changed on an existing cluster.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "DynamoDB DAX Cluster Has Encryption In Transit Enabled"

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
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidParameterValueException": "Invalid parameter supplied",
        "ClusterNotFoundFault": "Cluster not found (may have been deleted mid-scan)",
        "ServiceUnavailableException": "DAX service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_cluster(cluster):
    """
    Returns (status, evidence) based on ClusterEndpointEncryptionType.
    Valid values per AWS API: "TLS" or "NONE".
    """
    encryption_type = cluster.get("ClusterEndpointEncryptionType")

    if encryption_type == "TLS":
        return "COMPLIANT", "Encryption in transit is enabled (ClusterEndpointEncryptionType=TLS)"

    if encryption_type == "NONE":
        return "NON_COMPLIANT", "Encryption in transit is NOT enabled (ClusterEndpointEncryptionType=NONE) - set at creation time only, cluster must be recreated to fix"

    if not encryption_type:
        # Older clusters created before this field existed in the API may
        # not return it at all. Treat as non-compliant since TLS cannot be
        # confirmed, rather than silently skipping a real gap.
        return "NON_COMPLIANT", "ClusterEndpointEncryptionType field is missing - cluster likely predates TLS support and is not using TLS"

    return "SKIPPED", f"Unrecognized ClusterEndpointEncryptionType value '{encryption_type}' - could not determine encryption state"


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
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ClusterName": "N/A", "ClusterArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # List/describe DAX clusters (paginated)
        try:
            clusters = []
            paginator = client.get_paginator("describe_clusters")
            for page in paginator.paginate():
                clusters.extend(page.get("Clusters", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ClusterName": "N/A", "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not describe DAX clusters - {classify_error(e)}",
            })
            continue

        if not clusters:
            continue

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")

            status, evidence = evaluate_cluster(cluster)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "ClusterName": cluster_name, "ClusterArn": cluster_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"dax_cluster_encryption_in_transit_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ClusterName", "ClusterArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()