#!/usr/bin/env python3
"""
Control      : ElastiCache (Redis OSS) Cache Cluster has At-Rest Encryption enabled
Scope        : Replication Groups + standalone Cache Clusters (non-RG) + Serverless Caches
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = "ElastiCache Redis Cache Cluster - At-Rest Encryption Enabled"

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
def classify_error(e):
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    if isinstance(e, EndpointConnectionError):
        return f"RegionUnavailable: {str(e)}"
    return f"Error: {str(e)}"


def is_redis_engine(engine):
    return (engine or "").lower() == "redis"


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_replication_group(rg, region, account_id):
    if not is_redis_engine(rg.get("Engine", "")):
        return None

    rg_id = rg.get("ReplicationGroupId", "N/A")
    arn = rg.get("ARN", f"arn:aws:elasticache:{region}:{account_id}:replicationgroup:{rg_id}")
    at_rest = rg.get("AtRestEncryptionEnabled", False)

    if at_rest:
        status, evidence = "COMPLIANT", "At-rest encryption is enabled on the replication group"
    else:
        status, evidence = "NON_COMPLIANT", "At-rest encryption is NOT enabled on the replication group"

    return {
        "Region": region, "ResourceType": "ReplicationGroup", "ResourceId": rg_id,
        "ResourceArn": arn, "Status": status, "Evidence": evidence
    }


def evaluate_standalone_cluster(cluster, region, account_id):
    """Standalone cache cluster = CacheClusterId present but no ReplicationGroupId."""
    if cluster.get("ReplicationGroupId"):
        return None  # belongs to an RG, already evaluated there
    if not is_redis_engine(cluster.get("Engine", "")):
        return None  # out of scope (e.g. memcached)

    cluster_id = cluster.get("CacheClusterId", "N/A")
    arn = cluster.get("ARN", f"arn:aws:elasticache:{region}:{account_id}:cluster:{cluster_id}")
    at_rest = cluster.get("AtRestEncryptionEnabled", False)

    if at_rest:
        status, evidence = "COMPLIANT", "At-rest encryption is enabled on the standalone cache cluster"
    else:
        status, evidence = "NON_COMPLIANT", "At-rest encryption is NOT enabled on the standalone cache cluster"

    return {
        "Region": region, "ResourceType": "StandaloneCacheCluster", "ResourceId": cluster_id,
        "ResourceArn": arn, "Status": status, "Evidence": evidence
    }


def evaluate_serverless_cache(cache, region, account_id):
    """Serverless Redis OSS caches are always encrypted at rest by design (not configurable)."""
    if not is_redis_engine(cache.get("Engine", "")):
        return None

    name = cache.get("ServerlessCacheName", "N/A")
    arn = cache.get("ARN", f"arn:aws:elasticache:{region}:{account_id}:serverlesscache:{name}")

    return {
        "Region": region, "ResourceType": "ServerlessCache", "ResourceId": name,
        "ResourceArn": arn, "Status": "COMPLIANT",
        "Evidence": "Serverless Redis OSS cache - at-rest encryption is always enabled by design"
    }


def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("elasticache", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "N/A", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        # --- Replication Groups ---
        try:
            paginator = client.get_paginator("describe_replication_groups")
            for page in paginator.paginate():
                for rg in page.get("ReplicationGroups", []):
                    row = evaluate_replication_group(rg, region, account_id)
                    if row is None:
                        continue
                    total_checked += 1
                    if row["Status"] == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                    results.append(row)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "ReplicationGroup", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })

        # --- Standalone Cache Clusters (not part of a replication group) ---
        try:
            paginator = client.get_paginator("describe_cache_clusters")
            for page in paginator.paginate():
                for cluster in page.get("CacheClusters", []):
                    row = evaluate_standalone_cluster(cluster, region, account_id)
                    if row is None:
                        continue
                    total_checked += 1
                    if row["Status"] == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                    results.append(row)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "StandaloneCacheCluster", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })

        # --- Serverless Caches ---
        try:
            paginator = client.get_paginator("describe_serverless_caches")
            for page in paginator.paginate():
                for cache in page.get("ServerlessCaches", []):
                    row = evaluate_serverless_cache(cache, region, account_id)
                    if row is None:
                        continue
                    total_checked += 1
                    compliant += 1  # always COMPLIANT-by-design
                    results.append(row)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code not in ("UnknownOperationException", "InvalidAction"):
                skipped += 1
                results.append({
                    "Region": region, "ResourceType": "ServerlessCache", "ResourceId": "N/A",
                    "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"elasticache_redis_atrest_encryption_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"]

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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()