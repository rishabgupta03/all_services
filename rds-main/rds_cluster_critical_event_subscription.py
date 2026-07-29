#!/usr/bin/env python3

"""
Check ID : rds_cluster_critical_event_subscription
Title    : RDS cluster event subscription is enabled for maintenance and failure categories
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS cluster event subscription is enabled for maintenance and failure categories"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_cluster_critical_event_subscription-audit"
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

def error_code(exc):
    """Pull a clean error code out of a ClientError, fallback to str(exc)."""
    try:
        return exc.response["Error"]["Code"]
    except Exception:
        return str(exc)

REQUIRED_CATEGORIES = {"maintenance", "failure"}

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
            client = session.client("rds", region_name=region)

            cluster_paginator = client.get_paginator("describe_db_clusters")
            clusters = []
            for page in cluster_paginator.paginate():
                clusters.extend(page.get("DBClusters", []))

            sub_paginator = client.get_paginator("describe_event_subscriptions")
            subscriptions = []
            for page in sub_paginator.paginate():
                subscriptions.extend(page.get("EventSubscriptionsList", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list clusters or event subscriptions: {error_code(e)}"
            })
            continue

        relevant_subs = [
            s for s in subscriptions
            if s.get("Enabled") and s.get("SourceType") in ("db-cluster", None, "")
        ]

        for cluster in clusters:

            total_checked += 1
            resource_id = cluster.get("DBClusterIdentifier", "N/A")
            resource_arn = cluster.get("DBClusterArn", "N/A")

            covered = False
            for sub in relevant_subs:
                source_ids = sub.get("SourceIdsList", [])
                if source_ids and resource_id not in source_ids:
                    continue

                categories = set(sub.get("EventCategoriesList", []))
                if not categories or REQUIRED_CATEGORIES.issubset(categories):
                    covered = True
                    break

            if covered:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Cluster is covered by an enabled event subscription for maintenance and failure events"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "No enabled event subscription covers this cluster for maintenance/failure categories"

            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"rds_cluster_critical_event_subscription_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()

        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {CONTROL_NAME}")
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
