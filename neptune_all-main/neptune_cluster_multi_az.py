#!/usr/bin/env python3
"""
Control     : Neptune cluster has Multi-AZ enabled
Description : For every enabled region, lists all Neptune clusters via
              describe_db_clusters filtered by engine=neptune, then checks
              each cluster's MultiAZ flag.

              MultiAZ = True  → COMPLIANT
              MultiAZ = False → NON_COMPLIANT

              When disabled, the cluster has no standby replica in a
              separate Availability Zone. A single-AZ failure results in
              downtime until Neptune promotes a replica or restores from
              backup. Multi-AZ provides automatic failover to a standby
              replica with no manual intervention.

              MultiAZ is returned directly in the describe_db_clusters
              response - no per-cluster API call needed.

              Note: Neptune uses a non-standard endpoint pattern (RDS API)
              so get_available_regions("neptune") is unreliable. This
              script scans all opted-in regions and lets unreachable ones
              fall into clean SKIPPED rows via BotoCoreError handling.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Neptune Cluster Has Multi-AZ Enabled"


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
    into memory.
    """
    clusters  = []
    paginator = neptune_client.get_paginator("describe_db_clusters")
    for page in paginator.paginate(
        Filters=[{"Name": "engine", "Values": ["neptune"]}]
    ):
        clusters.extend(page.get("DBClusters", []))
    return clusters


def multi_az_status(cluster):
    """
    Returns (status: str, evidence: str) from the cluster object.
    Includes availability zones and cluster status for context.
    """
    cluster_id     = cluster.get("DBClusterIdentifier", "unknown")
    cluster_status = cluster.get("Status",        "unknown")
    engine_version = cluster.get("EngineVersion", "unknown")
    multi_az       = cluster.get("MultiAZ")
    availability_zones = ", ".join(cluster.get("AvailabilityZones") or []) or "unknown"

    if multi_az is None:
        return (
            "SKIPPED",
            "MultiAZ field absent in API response - "
            "unable to determine compliance",
        )

    if multi_az:
        return (
            "COMPLIANT",
            f"Multi-AZ is enabled for cluster '{cluster_id}' "
            f"(engine version: {engine_version}, "
            f"availability zones: {availability_zones}, "
            f"cluster status: {cluster_status})",
        )

    return (
        "NON_COMPLIANT",
        f"Multi-AZ is disabled for cluster '{cluster_id}' - "
        f"cluster has no standby replica in a separate AZ, "
        f"a single-AZ failure will cause downtime "
        f"(engine version: {engine_version}, "
        f"availability zones: {availability_zones}, "
        f"cluster status: {cluster_status})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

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

            status, evidence = multi_az_status(cluster)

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
def write_csv(results, account_id):
    filename = f"neptune_cluster_multi_az_enabled_{account_id}.csv"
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
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO NEPTUNE CLUSTERS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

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