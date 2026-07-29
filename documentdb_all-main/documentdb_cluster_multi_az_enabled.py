#!/usr/bin/env python3
"""
Control: DocumentDB cluster has Multi-AZ enabled.

DocumentDB does not expose a single "MultiAZ" boolean the way RDS does -
high availability is determined by whether the cluster has multiple
instances spread across multiple Availability Zones. This script treats a
cluster as Multi-AZ compliant when it has at least 2 instances placed in at
least 2 distinct Availability Zones.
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


MIN_INSTANCES = 2
MIN_AZS = 2


def get_instances_by_cluster(docdb):
    """Returns {cluster_id: [(instance_id, az), ...]}"""
    paginator = docdb.get_paginator("describe_db_instances")
    by_cluster = {}
    for page in paginator.paginate(
        Filters=[{"Name": "engine", "Values": ["docdb"]}]
    ):
        for instance in page.get("DBInstances", []):
            cluster_id = instance.get("DBClusterIdentifier")
            if not cluster_id:
                continue
            by_cluster.setdefault(cluster_id, []).append((
                instance.get("DBInstanceIdentifier", "N/A"),
                instance.get("AvailabilityZone", "Unknown")
            ))
    return by_cluster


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
            docdb = session.client("docdb", region_name=region)
            cluster_paginator = docdb.get_paginator("describe_db_clusters")
            clusters = []
            for page in cluster_paginator.paginate(
                Filters=[{"Name": "engine", "Values": ["docdb"]}]
            ):
                clusters.extend(page.get("DBClusters", []))
            instances_by_cluster = get_instances_by_cluster(docdb)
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
            instances = instances_by_cluster.get(cluster_id, [])

            if not instances:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "ClusterId": cluster_id,
                    "ClusterArn": cluster_arn,
                    "Status": "SKIPPED",
                    "Evidence": "Cluster has no instances - Multi-AZ posture cannot be evaluated"
                })
                continue

            distinct_azs = {az for _, az in instances}
            instance_count = len(instances)
            az_count = len(distinct_azs)

            if instance_count >= MIN_INSTANCES and az_count >= MIN_AZS:
                status = "COMPLIANT"
                compliant += 1
                evidence = (
                    f"{instance_count} instance(s) across {az_count} Availability Zones "
                    f"({', '.join(sorted(distinct_azs))})"
                )
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"Only {instance_count} instance(s) across {az_count} Availability Zone(s) "
                    f"({', '.join(sorted(distinct_azs))}) - requires at least {MIN_INSTANCES} instances "
                    f"in at least {MIN_AZS} AZs for Multi-AZ redundancy"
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
    filename = f"docdb_multi_az_{account_id}_{timestamp}.csv"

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
        description="Check DocumentDB clusters have Multi-AZ redundancy (2+ instances across 2+ AZs)."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "DocumentDB - Multi-AZ Enabled"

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