#!/usr/bin/env python3
"""
Control: VPC subnet does not assign public IP addresses by default.
MapPublicIpOnLaunch is a direct field on each Subnet object returned by
describe_subnets - no extra API call needed.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "VPC Subnet Does Not Assign Public IP Addresses By Default"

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


def evaluate_subnet(subnet):
    """Return (status, evidence) for one subnet's auto-assign public IP setting."""
    if subnet.get("MapPublicIpOnLaunch"):
        return "NON_COMPLIANT", "MapPublicIpOnLaunch is enabled - instances get a public IP automatically unless overridden"
    return "COMPLIANT", "MapPublicIpOnLaunch is disabled"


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
            subnets = []
            for page in client.get_paginator("describe_subnets").paginate():
                subnets.extend(page.get("Subnets", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "EC2 endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "SubnetId": "N/A", "SubnetName": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "SubnetId": "N/A", "SubnetName": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for subnet in tqdm(subnets, desc=f"  {region}", leave=False):
            total_checked += 1
            subnet_id = subnet.get("SubnetId", "N/A")
            subnet_name = get_name_tag(subnet) or "N/A"

            try:
                status, evidence = evaluate_subnet(subnet)
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate subnet: {e}"
                skipped += 1

            results.append({
                "Region": region, "SubnetId": subnet_id, "SubnetName": subnet_name,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"vpc_subnet_no_auto_public_ip_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "SubnetId", "SubnetName", "Status", "Evidence"]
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