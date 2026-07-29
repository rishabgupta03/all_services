#!/usr/bin/env python3
"""
Control     : ElastiCache cluster should not be using public subnets.
Service     : Amazon ElastiCache / EC2 (VPC routing)
Logic       : Every ElastiCache cluster is associated with a Cache Subnet
              Group, which contains one or more VPC subnets. A subnet is
              considered "public" if its route table has an active route to
              an Internet Gateway (igw-...) for 0.0.0.0/0 or ::/0.

              For every ElastiCache cluster (Redis or Memcached) in every
              enabled region:
                - Any subnet in its subnet group is public -> NON_COMPLIANT
                - All subnets in its subnet group are private -> COMPLIANT
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "ElastiCache - Cluster Not Using Public Subnets"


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
        "CacheSubnetGroupNotFoundFault": "Cache subnet group no longer exists (deleted mid-scan)",
        "ThrottlingException": "Throttled by AWS API",
        "Throttling": "Throttled by AWS API",
    }
    return friendly.get(code, f"AWS error: {code}")


def is_subnet_public(ec2, subnet_id, cache):
    """True if the subnet's route table has an active route to an Internet Gateway."""
    if subnet_id in cache:
        return cache[subnet_id]

    route_tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
    ).get("RouteTables", [])

    if not route_tables:
        # No explicit association -> subnet uses the VPC's main route table
        vpc_id = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["VpcId"]
        route_tables = ec2.describe_route_tables(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc_id]},
                {"Name": "association.main", "Values": ["true"]},
            ]
        ).get("RouteTables", [])

    public = any(
        route.get("GatewayId", "").startswith("igw-") and route.get("State", "active") == "active"
        for rt in route_tables
        for route in rt.get("Routes", [])
    )
    cache[subnet_id] = public
    return public


def get_subnet_ids(elasticache, subnet_group_name, cache):
    """Return the list of subnet IDs in a cache subnet group, with caching."""
    if subnet_group_name in cache:
        return cache[subnet_group_name]

    resp = elasticache.describe_cache_subnet_groups(CacheSubnetGroupName=subnet_group_name)
    groups = resp.get("CacheSubnetGroups", [])
    subnet_ids = [s["SubnetIdentifier"] for g in groups for s in g.get("Subnets", [])]
    cache[subnet_group_name] = subnet_ids
    return subnet_ids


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
            ec2 = session.client("ec2", region_name=region)
            cc_pages = elasticache.get_paginator("describe_cache_clusters").paginate()
            clusters = [c for page in cc_pages for c in page.get("CacheClusters", [])]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            reason = classify_error(e) if isinstance(e, ClientError) else "Region endpoint not reachable"
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue

        subnet_group_cache = {}  # subnet group name -> [subnet IDs]
        subnet_public_cache = {}  # subnet ID -> True/False

        for cluster in tqdm(clusters, desc=f"  {region}", leave=False):
            total_checked += 1
            cluster_id = cluster.get("CacheClusterId", "N/A")
            cluster_arn = cluster.get("ARN", "N/A")
            subnet_group_name = cluster.get("CacheSubnetGroupName")

            if not subnet_group_name:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region, "ResourceId": cluster_id, "ResourceArn": cluster_arn,
                    "Status": "SKIPPED",
                    "Evidence": "No cache subnet group associated with this cluster (legacy/non-VPC configuration).",
                })
                continue

            try:
                subnet_ids = get_subnet_ids(elasticache, subnet_group_name, subnet_group_cache)
                public_subnets = [sid for sid in subnet_ids if is_subnet_public(ec2, sid, subnet_public_cache)]
            except ClientError as e:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region, "ResourceId": cluster_id, "ResourceArn": cluster_arn,
                    "Status": "SKIPPED", "Evidence": classify_error(e),
                })
                continue

            if public_subnets:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"Cluster uses subnet group '{subnet_group_name}', which includes public "
                    f"subnet(s) {public_subnets} (routed to an Internet Gateway)."
                )
            else:
                status = "COMPLIANT"
                compliant += 1
                evidence = (
                    f"Cluster uses subnet group '{subnet_group_name}'; all {len(subnet_ids)} "
                    f"associated subnet(s) are private (no Internet Gateway route)."
                )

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
    filename = f"ElastiCache_NoPublicSubnets_{account_id}_{timestamp}.csv"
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
        description="Audit ElastiCache clusters for public subnet exposure."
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