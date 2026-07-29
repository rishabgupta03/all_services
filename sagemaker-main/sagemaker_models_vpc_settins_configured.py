#!/usr/bin/env python3
"""
Control: Amazon SageMaker Model Has VPC Settings Enabled
Checks every SageMaker model in every enabled region for a populated
VpcConfig block. A model has VPC settings enabled when its VpcConfig
contains at least one Subnet and at least one SecurityGroupId. This
ensures model containers run inside your VPC rather than in the
SageMaker-managed public network, giving you control over network
routing, security group rules, and VPC flow log visibility.

A model is NON_COMPLIANT if:
  - VpcConfig is absent entirely, OR
  - VpcConfig is present but Subnets is empty, OR
  - VpcConfig is present but SecurityGroupIds is empty.
Both Subnets AND SecurityGroupIds must be non-empty to be COMPLIANT.

NOTE: VpcConfig on a SageMaker Model is distinct from VpcConfig on:
  - SageMaker Training Jobs
  - SageMaker Notebook Instances
  - SageMaker Endpoint Configurations
Each is a separate resource type and a separate control.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Amazon SageMaker Model Has VPC Settings Enabled"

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
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "ValidationException": "Validation error - model may be malformed",
        "ResourceNotFound": "Model not found (may have been deleted mid-scan)",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_vpc_config(vpc_config):
    """
    Returns (status, evidence) based on the model's VpcConfig block.
    Both Subnets and SecurityGroupIds must be non-empty to pass.
    """
    if not vpc_config:
        return "NON_COMPLIANT", (
            "No VpcConfig present - model containers run in the SageMaker-managed "
            "public network, outside your VPC"
        )

    subnets = vpc_config.get("Subnets", [])
    security_groups = vpc_config.get("SecurityGroupIds", [])

    missing = []
    if not subnets:
        missing.append("Subnets (empty)")
    if not security_groups:
        missing.append("SecurityGroupIds (empty)")

    if missing:
        return "NON_COMPLIANT", (
            f"VpcConfig is present but incomplete - missing: {', '.join(missing)}. "
            f"Both Subnets and SecurityGroupIds must be non-empty for VPC placement to take effect"
        )

    return "COMPLIANT", (
        f"VpcConfig is fully configured - "
        f"Subnets: [{', '.join(subnets)}], "
        f"SecurityGroupIds: [{', '.join(security_groups)}]"
    )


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
            client = session.client("sagemaker", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ModelName": "N/A", "ModelArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List models (paginated)
        try:
            models = []
            paginator = client.get_paginator("list_models")
            for page in paginator.paginate():
                models.extend(page.get("Models", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ModelName": "N/A", "ModelArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list models - {classify_error(e)}",
            })
            continue

        if not models:
            continue

        for model in models:
            model_name = model.get("ModelName", "N/A")
            model_arn = model.get("ModelArn", "N/A")
            total_checked += 1

            # 2. Describe model to get VpcConfig
            # (list_models does not include VpcConfig)
            try:
                detail = client.describe_model(ModelName=model_name)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ModelName": model_name, "ModelArn": model_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not describe model - {classify_error(e)}",
                })
                continue

            vpc_config = detail.get("VpcConfig")
            status, evidence = evaluate_vpc_config(vpc_config)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "ModelName": model_name, "ModelArn": model_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sagemaker_model_vpc_config_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ModelName", "ModelArn", "Status", "Evidence"]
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
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()