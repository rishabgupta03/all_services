#!/usr/bin/env python3
"""
Control: CloudFormation Stack Termination Protection Enabled
--------------------------------------------------------------
Checks every active CloudFormation stack (root stacks only) in every
enabled region and verifies EnableTerminationProtection is set to True.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "CloudFormation Stack Termination Protection Enabled"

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
def classify_error(e: ClientError) -> str:
    """
    Map a ClientError to a short, human-readable skip reason.
    Keeps error handling compact but still meaningful for the CSV/CLI.
    """
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "Throttling": "Throttled by AWS API - skipped",
        "OptInRequired": "Region not opted in - skipped",
        "InvalidClientTokenId": "Invalid credentials for this region",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def is_nested_stack(stack: dict) -> bool:
    """Nested stacks inherit termination protection from the root stack
    and cannot be evaluated independently, so they are excluded."""
    return "RootId" in stack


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
            client = session.client("cloudformation", region_name=region)
            paginator = client.get_paginator("describe_stacks")
            stacks = []
            for page in paginator.paginate():
                stacks.extend(page.get("Stacks", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "StackName": "N/A",
                "StackArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        for stack in stacks:
            if is_nested_stack(stack):
                continue  # excluded by design, not counted as skipped/checked

            total_checked += 1
            stack_name = stack.get("StackName", "N/A")
            stack_arn = stack.get("StackId", "N/A")
            protection_enabled = stack.get("EnableTerminationProtection", False)

            if protection_enabled:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Termination protection is enabled on this stack"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Termination protection is disabled on this stack"

            results.append({
                "Region": region,
                "StackName": stack_name,
                "StackArn": stack_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"cfn_termination_protection_{account_id}.csv"
    fieldnames = ["Account", "Region", "StackName", "StackArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "StackName": row["StackName"],
                "StackArn": row["StackArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV report generated: {csv_file}\n")


if __name__ == "__main__":
    main()