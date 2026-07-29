#!/usr/bin/env python3
"""
Control     : EFS file system should have no publicly accessible mount targets.
Service     : Amazon EFS / EC2 (VPC routing)
Logic       : For every EFS file system in every enabled region, inspect each
              mount target's subnet. A mount target is "publicly accessible"
              if its subnet's route table has an active route to an Internet
              Gateway (igw-...) for 0.0.0.0/0 or ::/0 -- i.e. the subnet is a
              public subnet.
                - Subnet has an IGW route -> NON_COMPLIANT
                - Subnet has no IGW route -> COMPLIANT
              A file system with no mount targets at all is COMPLIANT (it is
              not reachable through any mount target).
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "EFS - No Publicly Accessible Mount Targets"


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
        "FileSystemNotFound": "File system no longer exists (deleted mid-scan)",
        "InvalidSubnetID.NotFound": "Subnet no longer exists (deleted mid-scan)",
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
            efs = session.client("efs", region_name=region)
            ec2 = session.client("ec2", region_name=region)
            fs_pages = efs.get_paginator("describe_file_systems").paginate()
            file_systems = [fs for page in fs_pages for fs in page.get("FileSystems", [])]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            reason = classify_error(e) if isinstance(e, ClientError) else "Region endpoint not reachable"
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue

        subnet_cache = {}  # avoid repeat route-table lookups for the same subnet

        for fs in tqdm(file_systems, desc=f"  {region}", leave=False):
            fs_id = fs["FileSystemId"]
            fs_arn = fs.get("FileSystemArn", "N/A")

            try:
                mt_pages = efs.get_paginator("describe_mount_targets").paginate(FileSystemId=fs_id)
                mount_targets = [mt for page in mt_pages for mt in page.get("MountTargets", [])]
            except ClientError as e:
                total_checked += 1
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                    "Status": "SKIPPED", "Evidence": classify_error(e),
                })
                continue

            if not mount_targets:
                total_checked += 1
                compliant += 1
                results.append({
                    "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                    "Status": "COMPLIANT",
                    "Evidence": "No mount targets configured; file system is not reachable via any mount target.",
                })
                continue

            for mt in mount_targets:
                total_checked += 1
                mt_id = mt.get("MountTargetId", "N/A")
                subnet_id = mt.get("SubnetId", "N/A")

                try:
                    public = is_subnet_public(ec2, subnet_id, subnet_cache)
                except ClientError as e:
                    skipped += 1
                    results.append({
                        "Region": region, "ResourceId": mt_id, "ResourceArn": fs_arn,
                        "Status": "SKIPPED", "Evidence": classify_error(e),
                    })
                    continue

                if public:
                    non_compliant += 1
                    status = "NON_COMPLIANT"
                    evidence = (
                        f"Mount target '{mt_id}' (file system '{fs_id}') is in subnet "
                        f"'{subnet_id}', which routes to an Internet Gateway (public subnet)."
                    )
                else:
                    compliant += 1
                    status = "COMPLIANT"
                    evidence = (
                        f"Mount target '{mt_id}' (file system '{fs_id}') is in subnet "
                        f"'{subnet_id}', which has no Internet Gateway route (private subnet)."
                    )

                results.append({
                    "Region": region, "ResourceId": mt_id, "ResourceArn": fs_arn,
                    "Status": status, "Evidence": evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"EFS_PublicMountTargets_{account_id}_{timestamp}.csv"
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
        description="Audit EFS mount targets for public subnet exposure."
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