#!/usr/bin/env python3
"""
Control     : Neptune cluster has automated backups enabled with retention
              period equal to or greater than the configured minimum
Description : For every enabled region, lists all Neptune clusters via
              describe_db_clusters filtered by engine=neptune, then checks
              each cluster's BackupRetentionPeriod.

              Evaluation:
              - BackupRetentionPeriod == 0          -> NON_COMPLIANT
                (automated backups are disabled)
              - 0 < BackupRetentionPeriod < minimum -> NON_COMPLIANT
                (backups enabled but below required minimum)
              - BackupRetentionPeriod >= minimum    -> COMPLIANT

              The minimum retention period is supplied via --min-retention
              (default: 7 days). Adjust to match your organisation's policy.

              Usage:
                python3 neptune_cluster_backup_retention.py \\
                    --min-retention 7 \\
                    -R arn:aws:iam::123456789012:role/AuditRole

              Note: Neptune is accessed via the neptune client using the
              RDS describe_db_clusters API with an engine filter. Using
              get_regions() directly and catching BotoCoreError since
              Neptune endpoint naming is non-standard.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = (
    "Neptune Cluster Has Automated Backups Enabled With Retention Period "
    "Equal To Or Greater Than The Configured Minimum"
)
DEFAULT_MIN_RETENTION = 7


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
    """
    All opted-in regions enabled for this account. Neptune uses a
    non-standard endpoint pattern (RDS API) so get_available_regions
    ("neptune") is unreliable - scan all opted-in regions and handle
    unreachable ones as SKIPPED via BotoCoreError.
    """
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def explain_error(e, action=""):
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_neptune_clusters(neptune_client):
    """
    Paginate describe_db_clusters filtered to engine=neptune.
    Filtering at the API level avoids pulling RDS/Aurora clusters
    into memory unnecessarily.
    """
    clusters   = []
    paginator  = neptune_client.get_paginator("describe_db_clusters")
    for page in paginator.paginate(
        Filters=[{"Name": "engine", "Values": ["neptune"]}]
    ):
        clusters.extend(page.get("DBClusters", []))
    return clusters


def backup_retention_status(cluster, min_retention):
    """
    Returns (status: str, evidence: str).

    Three distinct NON_COMPLIANT cases are named separately so the
    remediation action is clear from the CSV alone.
    """
    cluster_id  = cluster.get("DBClusterIdentifier", "unknown")
    retention   = cluster.get("BackupRetentionPeriod")
    status_val  = cluster.get("Status", "unknown")

    if retention is None:
        return (
            "SKIPPED",
            "BackupRetentionPeriod field absent in API response - "
            "unable to determine compliance",
        )

    if retention == 0:
        return (
            "NON_COMPLIANT",
            f"Automated backups are disabled (BackupRetentionPeriod=0) "
            f"for cluster '{cluster_id}' (status: {status_val}) - "
            f"set BackupRetentionPeriod to at least {min_retention} to enable",
        )

    if retention < min_retention:
        return (
            "NON_COMPLIANT",
            f"Backup retention period is {retention} day(s) for cluster "
            f"'{cluster_id}' (status: {status_val}) - below the required "
            f"minimum of {min_retention} day(s)",
        )

    return (
        "COMPLIANT",
        f"Automated backups enabled with retention period of {retention} "
        f"day(s) for cluster '{cluster_id}' (status: {status_val}) - "
        f"meets the minimum of {min_retention} day(s)",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, min_retention):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}")
    print(f"Min retention   : {min_retention} day(s)\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            neptune = session.client("neptune", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            clusters = list_neptune_clusters(neptune)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "neptune:DescribeDBClusters"),
            })
            continue

        for cluster in clusters:
            cluster_id  = cluster.get("DBClusterIdentifier", "N/A")
            cluster_arn = cluster.get("DBClusterArn") or (
                f"arn:aws:rds:{region}:{account_id}:cluster:{cluster_id}"
            )

            status, evidence = backup_retention_status(cluster, min_retention)

            if status == "SKIPPED":
                skipped += 1
            else:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  cluster_id,
                "ResourceArn": cluster_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id, min_retention):
    filename = (
        f"neptune_cluster_backup_retention_min{min_retention}d_{account_id}.csv"
    )
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
            ],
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
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    parser.add_argument(
        "--min-retention",
        type=int,
        default=DEFAULT_MIN_RETENTION,
        help=(
            f"Minimum required backup retention period in days "
            f"(default: {DEFAULT_MIN_RETENTION}). Adjust to match "
            f"your organisation's policy."
        ),
    )
    args = parser.parse_args()

    if args.min_retention < 1:
        parser.error("--min-retention must be at least 1")
    if args.min_retention > 35:
        parser.error("--min-retention cannot exceed 35 (Neptune maximum)")

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, args.min_retention
    )

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO NEPTUNE CLUSTERS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id, args.min_retention)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()