#!/usr/bin/env python3
"""
Control: VPC has both public and private subnets.

A subnet's public/private nature is not a stored attribute - it is derived
from its associated route table. A subnet is "public" if its route table
has a route with a GatewayId starting with "igw-" (an Internet Gateway);
anything else is "private", even if it routes outbound traffic through a
NAT Gateway, since that is still not directly internet-reachable.

Route table association: describe_route_tables gives explicit SubnetId
associations. A subnet with no explicit association inherits the VPC's
main route table (Association.Main=True) - that fallback is handled
explicitly. A VPC is COMPLIANT only if it has at least one subnet
classified public AND at least one classified private.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "VPC Has Both Public And Private Subnets"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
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
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "RequestLimitExceeded": "Throttled by AWS API - request rate exceeded",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def get_name_tag(resource):
    for tag in resource.get("Tags", []):
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def route_table_for_subnet(route_tables, subnet_id):
    """Return the explicitly associated route table for a subnet, or the
    VPC's main route table if none is explicitly associated."""
    main_rt = None
    for rt in route_tables:
        for assoc in rt.get("Associations", []):
            if assoc.get("SubnetId") == subnet_id:
                return rt
            if assoc.get("Main"):
                main_rt = rt
    return main_rt


def route_table_has_igw_route(route_table):
    if not route_table:
        return False
    for route in route_table.get("Routes", []):
        if route.get("GatewayId", "").startswith("igw-"):
            return True
    return False


def evaluate_vpc(client, vpc_id):
    """Return (status, evidence) for one VPC's public/private subnet mix."""
    subnets = []
    for page in client.get_paginator("describe_subnets").paginate(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]):
        subnets.extend(page.get("Subnets", []))

    if not subnets:
        return "NON_COMPLIANT", "VPC has no subnets at all"

    route_tables = []
    for page in client.get_paginator("describe_route_tables").paginate(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]):
        route_tables.extend(page.get("RouteTables", []))

    public_subnets = []
    private_subnets = []
    for subnet in subnets:
        subnet_id = subnet.get("SubnetId", "unknown")
        rt = route_table_for_subnet(route_tables, subnet_id)
        if route_table_has_igw_route(rt):
            public_subnets.append(subnet_id)
        else:
            private_subnets.append(subnet_id)

    if public_subnets and private_subnets:
        return "COMPLIANT", (
            f"{len(public_subnets)} public subnet(s) ({', '.join(public_subnets)}) and "
            f"{len(private_subnets)} private subnet(s) ({', '.join(private_subnets)})"
        )

    if public_subnets and not private_subnets:
        return "NON_COMPLIANT", f"All {len(public_subnets)} subnet(s) are public - no private subnet found"

    return "NON_COMPLIANT", f"All {len(private_subnets)} subnet(s) are private - no public subnet found"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("ec2", region_name=region)
            vpcs = []
            for page in client.get_paginator("describe_vpcs").paginate():
                vpcs.extend(page.get("Vpcs", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "EC2 endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "VpcId": "N/A", "VpcName": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "VpcId": "N/A", "VpcName": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for vpc in tqdm(vpcs, desc=f"  {region}", leave=False):
            total_checked += 1
            vpc_id = vpc.get("VpcId", "N/A")
            vpc_name = get_name_tag(vpc) or "N/A"

            try:
                status, evidence = evaluate_vpc(client, vpc_id)
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            except ClientError as e:
                _, reason = classify_error(e)
                status = "SKIPPED"
                evidence = f"Could not fetch subnets/route tables: {reason}"
                skipped += 1
                total_checked -= 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate VPC: {e}"
                skipped += 1
                total_checked -= 1

            results.append({
                "Region": region, "VpcId": vpc_id, "VpcName": vpc_name,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"vpc_public_private_subnets_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "VpcId", "VpcName", "Status", "Evidence"]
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
        regions = get_regions(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()