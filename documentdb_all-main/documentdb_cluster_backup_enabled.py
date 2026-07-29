#!/usr/bin/env python3
"""
Control: DocumentDB cluster has automated backups enabled with a retention
period of at least 7 days.

Checks every DocumentDB cluster in every enabled region and verifies that
BackupRetentionPeriod is set and meets or exceeds a configurable minimum
(default 7 days). A retention period of 0 means automated backups are
disabled.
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


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, min_retention_days=7):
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
            docdb = session.client("docdb", region_name=region)
            paginator = docdb.get_paginator("describe_db_clusters")
            clusters = []
            for page in paginator.paginate(
                Filters=[{"Name": "engine", "Values": ["docdb"]}]
            ):
                clusters.extend(page.get("DBClusters", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "ClusterId": "N/A",
                "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for cluster in clusters:
            total_checked += 1
            cluster_id = cluster.get("DBClusterIdentifier", "N/A")
            cluster_arn = cluster.get("DBClusterArn", "N/A")
            retention = cluster.get("BackupRetentionPeriod", 0)

            if retention >= min_retention_days:
                status = "COMPLIANT"
                compliant += 1
                evidence = (
                    f"Automated backups enabled with {retention} day(s) retention "
                    f"(meets minimum of {min_retention_days})"
                )
            elif retention == 0:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Automated backups are disabled (retention period is 0 days)"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"Automated backups enabled but retention is only {retention} day(s), "
                    f"below minimum of {min_retention_days}"
                )

            results.append({
                "Region": region,
                "ClusterId": cluster_id,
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
    filename = f"docdb_backup_retention_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ClusterId", "ClusterArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ClusterId": row["ClusterId"],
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
        description="Check DocumentDB clusters for automated backups with adequate retention period."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    parser.add_argument(
        "--min-retention-days",
        type=int,
        default=7,
        help="Minimum backup retention period in days required to be COMPLIANT (default: 7)"
    )
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "DocumentDB - Automated Backups Enabled With Minimum 7 Day Retention"

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, min_retention_days=args.min_retention_days
    )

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