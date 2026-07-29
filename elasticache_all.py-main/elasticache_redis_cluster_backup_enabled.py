#!/usr/bin/env python3
"""
Control     : ElastiCache Redis cache cluster should have automated snapshot
              backups enabled with a retention period of at least 7 days.
Service     : Amazon ElastiCache
Logic       : For every Redis cache cluster (Engine == "redis") in every
              enabled region, check the SnapshotRetentionLimit field.
                - SnapshotRetentionLimit == 0        -> NON_COMPLIANT (backups disabled)
                - 1 <= SnapshotRetentionLimit < 7     -> NON_COMPLIANT (below minimum)
                - SnapshotRetentionLimit >= 7         -> COMPLIANT
              Memcached clusters do not support snapshots at all and are out
              of scope for this control -- they are filtered out before the
              loop and not counted.
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "ElastiCache - Redis Snapshot Backups Enabled (Retention >= 7 Days)"
MIN_RETENTION_DAYS = 7


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.client("sts")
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
def classify_error(e):
    """Turn a ClientError into one short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown") if hasattr(e, "response") else "Unknown"
    friendly = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "CacheClusterNotFoundFault": "Cache cluster no longer exists (deleted mid-scan)",
        "ThrottlingException": "Throttled by AWS API",
        "Throttling": "Throttled by AWS API",
    }
    return friendly.get(code, f"AWS error: {code}")


def is_redis(cluster):
    return (cluster.get("Engine") or "").lower() == "redis"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            elasticache = session.client("elasticache", region_name=region)
            cc_pages = elasticache.get_paginator("describe_cache_clusters").paginate()
            clusters = [c for page in cc_pages for c in page.get("CacheClusters", []) if is_redis(c)]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            reason = classify_error(e) if isinstance(e, ClientError) else "Region endpoint not reachable"
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue

        for cluster in tqdm(clusters, desc=f"  {region}", leave=False):
            total_checked += 1
            cluster_id = cluster.get("CacheClusterId", "N/A")
            cluster_arn = cluster.get("ARN", "N/A")

            try:
                # =========================================
                # ACTUAL CONTROL LOGIC
                # =========================================
                retention = cluster.get("SnapshotRetentionLimit", 0)

                if retention == 0:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = "Automated snapshot backups are disabled (SnapshotRetentionLimit = 0)."
                elif retention < MIN_RETENTION_DAYS:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = (
                        f"Snapshot backups are enabled but retention is only {retention} day(s), "
                        f"below the required minimum of {MIN_RETENTION_DAYS} days."
                    )
                else:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = f"Snapshot backups are enabled with a retention of {retention} days."
            except Exception as e:
                # Defensive: malformed/unexpected API response shape
                total_checked -= 1
                skipped += 1
                status = "SKIPPED"
                evidence = f"Could not evaluate SnapshotRetentionLimit: {e}"

            results.append({
                "Region": region, "ResourceId": cluster_id, "ResourceArn": cluster_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"ElastiCache_Redis_SnapshotRetention_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Audit ElastiCache Redis clusters for snapshot backup retention (>= 7 days)."
    )
    parser.add_argument("-R", "--role-arn", default=None, help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control          : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")


if __name__ == "__main__":
    main()