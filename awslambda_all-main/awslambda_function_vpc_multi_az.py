#!/usr/bin/env python3
"""
Control: Lambda function is configured with VPC subnets in at least two
Availability Zones.

list_functions() returns each function's VpcConfig.SubnetIds, but not the AZ
each subnet lives in — that requires ec2:DescribeSubnets. Subnet->AZ lookups
are cached per region so the same subnet is never looked up twice.

Functions with no VPC config at all are treated as NON_COMPLIANT (they fail
the "configured with subnets in >=2 AZs" requirement outright), not skipped.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function - VPC Subnets in Multiple AZs"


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
    """Turn a ClientError into a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    known = {
        "AccessDeniedException": "Access denied for API in this region",
        "UnauthorizedOperation": "Not authorized to describe subnets in this region",
        "UnrecognizedClientException": "Region not enabled for this account",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS, skipped after retry",
        "InvalidSubnetID.NotFound": "One or more configured subnets no longer exist",
    }
    return known.get(code, f"AWS error ({code})")


def get_subnet_azs(ec2_client, subnet_ids, cache):
    """Resolve subnet IDs to AZs using a per-region cache, fetching only misses."""
    missing = [s for s in subnet_ids if s not in cache]
    if missing:
        resp = ec2_client.describe_subnets(SubnetIds=missing)
        for subnet in resp.get("Subnets", []):
            cache[subnet["SubnetId"]] = subnet["AvailabilityZone"]
    return [cache[s] for s in subnet_ids if s in cache]


def evaluate_vpc_config(fn, ec2_client, subnet_cache):
    """Return (status, evidence) for a single function's VPC/subnet setup."""
    vpc_config = fn.get("VpcConfig") or {}
    subnet_ids = vpc_config.get("SubnetIds", [])

    if not subnet_ids:
        return "NON_COMPLIANT", "Function is not configured with any VPC subnets"

    try:
        azs = get_subnet_azs(ec2_client, subnet_ids, subnet_cache)
    except ClientError as e:
        return "SKIPPED", classify_error(e)

    distinct_azs = sorted(set(azs))

    if len(distinct_azs) >= 2:
        return "COMPLIANT", f"Subnets span {len(distinct_azs)} AZs: {', '.join(distinct_azs)}"

    if distinct_azs:
        return "NON_COMPLIANT", f"Subnets span only 1 AZ ({distinct_azs[0]}); requires at least 2"

    return "SKIPPED", "Could not resolve Availability Zone for configured subnet(s)"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            lambda_client = session.client("lambda", region_name=region)
            ec2_client = session.client("ec2", region_name=region)
            functions = []
            for page in lambda_client.get_paginator("list_functions").paginate():
                functions.extend(page.get("Functions", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "FunctionName": "N/A",
                "FunctionArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        subnet_cache = {}

        for fn in tqdm(functions, desc=f"  {region}", leave=False):
            total_checked += 1
            fn_name = fn.get("FunctionName", "N/A")
            fn_arn = fn.get("FunctionArn", "N/A")

            status, evidence = evaluate_vpc_config(fn, ec2_client, subnet_cache)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "FunctionName": fn_name, "FunctionArn": fn_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"lambda_vpc_multi_az_{account_id}.csv"
    fieldnames = ["Account", "Region", "FunctionName", "FunctionArn", "Status", "Evidence"]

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
        description="Control: Lambda function is configured with VPC subnets in at least two AZs"
    )
    parser.add_argument("-R", "--role-arn", help="Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    filename = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 50)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 50)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Report    : {filename}")
    print("=" * 50 + "\n")


if __name__ == "__main__":
    main()