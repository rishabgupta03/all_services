#!/usr/bin/env python3
"""
Control: Amazon SageMaker Model Has Network Isolation Enabled
Checks every SageMaker model in every enabled region for the
"EnableNetworkIsolation" flag. When True, model containers are
isolated from all external network traffic - they cannot make any
outbound internet calls, which prevents data exfiltration and limits
the blast radius of a compromised model container.

Network isolation is set at model creation time but CAN be changed
via UpdateModel (unlike DAX encryption which is creation-only).
However UpdateModel requires deleting and recreating endpoint configs
and endpoints that reference the model - effectively a redeployment.

A model is NON_COMPLIANT if EnableNetworkIsolation is False or absent.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Amazon SageMaker Model Has Network Isolation Enabled"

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


def evaluate_model(model_name, model_arn, enable_network_isolation):
    """
    Returns (status, evidence) based on EnableNetworkIsolation flag.
    """
    if enable_network_isolation is True:
        return "COMPLIANT", (
            "EnableNetworkIsolation is True - model containers are isolated "
            "from external network traffic"
        )

    if enable_network_isolation is False:
        return "NON_COMPLIANT", (
            "EnableNetworkIsolation is False - model containers have unrestricted "
            "outbound network access, risking data exfiltration from compromised containers"
        )

    # Field missing entirely in API response
    return "NON_COMPLIANT", (
        "EnableNetworkIsolation field not present in describe_model response - "
        "network isolation is assumed disabled"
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

            # 2. Describe model to get EnableNetworkIsolation
            # (list_models does not include this field)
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

            enable_network_isolation = detail.get("EnableNetworkIsolation")
            status, evidence = evaluate_model(model_name, model_arn, enable_network_isolation)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "ModelName": model_name, "ModelArn": model_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sagemaker_model_network_isolation_{account_id}.csv"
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