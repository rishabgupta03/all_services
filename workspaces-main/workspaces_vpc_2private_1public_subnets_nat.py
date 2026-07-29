#!/usr/bin/env python3
"""
Control : workspaces_vpc_2private_1public_subnets_nat
Service : WorkSpaces
Logic   : The VPC backing a WorkSpaces directory should follow the AWS
          recommended architecture:
            - at least 2 private subnets (route out via a NAT Gateway)
            - at least 1 public subnet (route out via an Internet Gateway)
            - at least 1 available NAT Gateway in the VPC
          A directory's VPC is NON_COMPLIANT if any of these are missing.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "workspaces_vpc_2private_1public_subnets_nat"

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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    code = e.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
        return f"Auth error ({code})"
    if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    return f"Error: {code}"


def add_row(results, account_id, region, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_directories(ws_client):
    """Manual pagination for describe_workspace_directories (no built-in paginator)."""
    directories, next_token = [], None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        resp = ws_client.describe_workspace_directories(**kwargs)
        directories.extend(resp.get("Directories", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
    return directories


def classify_subnets(ec2, vpc_id):
    """Return (public_subnet_count, private_with_nat_route_count) for a VPC."""
    route_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["RouteTables"]

    subnet_rt_map, main_rt = {}, None
    for rt in route_tables:
        is_main = False
        for assoc in rt.get("Associations", []):
            if assoc.get("SubnetId"):
                subnet_rt_map[assoc["SubnetId"]] = rt
            if assoc.get("Main"):
                is_main = True
        if is_main:
            main_rt = rt

    subnets = ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["Subnets"]

    public, private_with_nat = 0, 0
    for subnet in subnets:
        rt = subnet_rt_map.get(subnet["SubnetId"], main_rt)
        if not rt:
            continue
        routes = rt.get("Routes", [])
        has_igw = any(r.get("GatewayId", "").startswith("igw-") for r in routes)
        has_nat = any("NatGatewayId" in r for r in routes)

        if has_igw:
            public += 1
        elif has_nat:
            private_with_nat += 1

    return public, private_with_nat


def has_available_nat_gateway(ec2, vpc_id):
    nat_gws = ec2.describe_nat_gateways(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "state", "Values": ["available"]},
        ]
    )["NatGateways"]
    return len(nat_gws) > 0


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ws_client = session.client("workspaces", region_name=region)
            ec2 = session.client("ec2", region_name=region)
            directories = list_directories(ws_client)
        except ClientError as e:
            skipped += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue

        for directory in directories:
            dir_id = directory["DirectoryId"]
            arn = f"arn:aws:workspaces:{region}:{account_id}:directory/{dir_id}"
            subnet_ids = directory.get("SubnetIds", [])

            if not subnet_ids:
                skipped += 1
                add_row(results, account_id, region, dir_id, arn, "SKIPPED",
                        "Directory has no associated subnets")
                continue

            total_checked += 1

            try:
                subnet_info = ec2.describe_subnets(SubnetIds=[subnet_ids[0]])["Subnets"]
                vpc_id = subnet_info[0]["VpcId"]

                public_count, private_nat_count = classify_subnets(ec2, vpc_id)
                nat_available = has_available_nat_gateway(ec2, vpc_id)

                if public_count >= 1 and private_nat_count >= 2 and nat_available:
                    status = "COMPLIANT"
                    evidence = (f"VPC {vpc_id} has {public_count} public subnet(s), "
                                f"{private_nat_count} private subnet(s) with NAT route, "
                                f"and an available NAT Gateway")
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    evidence = (f"VPC {vpc_id} has {public_count} public subnet(s), "
                                f"{private_nat_count} private subnet(s) with NAT route, "
                                f"NAT Gateway available={nat_available} "
                                f"(requires >=1 public, >=2 private-with-NAT, and a NAT Gateway)")
                    non_compliant += 1

            except ClientError as e:
                total_checked -= 1
                skipped += 1
                status, evidence = "SKIPPED", classify_error(e)

            add_row(results, account_id, region, dir_id, arn, status, evidence)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
