#!/usr/bin/env python3
"""
Control     : VPC has an Amazon EC2 VPC endpoint
Description : For every enabled region, lists all VPCs and checks whether
              each one has a VPC endpoint for the Amazon EC2 service
              (com.amazonaws.{region}.ec2).

              An EC2 VPC endpoint allows EC2 API calls to remain within
              the AWS network without traversing the public internet,
              improving security posture for private subnets.

              Evaluation per VPC:
              - VPC has an available/pending EC2 endpoint → COMPLIANT
              - VPC has no EC2 endpoint                  → NON_COMPLIANT

              Two calls per region (no per-VPC API call):
              1. describe_vpcs       → all VPCs in the region
              2. describe_vpc_endpoints filtered by the EC2 service name
                 → builds a set of VPC IDs that already have one

              Default VPCs are evaluated alongside custom VPCs and
              clearly labelled in evidence - some organisations
              intentionally remove default VPCs, while others keep them.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "VPC Has An Amazon EC2 VPC Endpoint"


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
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session, service_name):
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled   = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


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


def get_vpc_name(vpc):
    """Extracts Name tag or returns VPC ID as fallback."""
    for tag in vpc.get("Tags") or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return vpc.get("VpcId", "unknown")


def list_vpcs(ec2_client):
    """Paginate describe_vpcs - returns all VPC objects."""
    vpcs      = []
    paginator = ec2_client.get_paginator("describe_vpcs")
    for page in paginator.paginate():
        vpcs.extend(page.get("Vpcs", []))
    return vpcs


def get_vpcs_with_ec2_endpoint(ec2_client, region):
    """
    Returns a set of VPC IDs that have an available or pending EC2
    VPC endpoint. Filtered at the API level by service name to avoid
    pulling all endpoints into memory.
    """
    ec2_service = f"com.amazonaws.{region}.ec2"
    vpc_ids     = set()
    paginator   = ec2_client.get_paginator("describe_vpc_endpoints")
    for page in paginator.paginate(
        Filters=[
            {"Name": "service-name",        "Values": [ec2_service]},
            {"Name": "vpc-endpoint-state",  "Values": ["available", "pending"]},
        ]
    ):
        for endpoint in page.get("VpcEndpoints", []):
            vpc_id = endpoint.get("VpcId")
            if vpc_id:
                vpc_ids.add(vpc_id)
    return vpc_ids


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_service_regions(session, "ec2")
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ec2 = session.client("ec2", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            vpcs = list_vpcs(ec2)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "ec2:DescribeVpcs"),
            })
            continue

        try:
            vpcs_with_endpoint = get_vpcs_with_ec2_endpoint(ec2, region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "ec2:DescribeVpcEndpoints"),
            })
            continue

        ec2_service = f"com.amazonaws.{region}.ec2"

        for vpc in vpcs:
            vpc_id       = vpc.get("VpcId",     "N/A")
            vpc_name     = get_vpc_name(vpc)
            cidr         = vpc.get("CidrBlock",  "unknown")
            is_default   = vpc.get("IsDefault",  False)
            resource_arn = (
                f"arn:aws:ec2:{region}:{account_id}:vpc/{vpc_id}"
            )
            resource_id  = (
                f"{vpc_id} ({vpc_name})" if vpc_name != vpc_id
                else vpc_id
            )
            default_label = " [default VPC]" if is_default else ""

            total_checked += 1

            if vpc_id in vpcs_with_endpoint:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"EC2 VPC endpoint ({ec2_service}) is present in "
                    f"VPC '{vpc_id}'{default_label} "
                    f"(CIDR: {cidr}, region: {region})"
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"No EC2 VPC endpoint ({ec2_service}) found in "
                    f"VPC '{vpc_id}'{default_label} "
                    f"(CIDR: {cidr}, region: {region}) - EC2 API calls "
                    f"from this VPC traverse the public internet"
                )

            results.append({
                "Region":      region,
                "ResourceId":  resource_id,
                "ResourceArn": resource_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"vpc_has_ec2_endpoint_{account_id}.csv"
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
        overall = "NO VPCS FOUND"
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