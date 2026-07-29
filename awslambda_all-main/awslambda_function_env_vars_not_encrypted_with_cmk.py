#!/usr/bin/env python3
"""
Control : Lambda Function Environment Variables Encrypted with Customer-Managed KMS Key
Checks every Lambda function in every enabled region and verifies that, where
environment variables are configured, they are encrypted using a customer-managed
KMS key (CMK) rather than the default AWS-managed Lambda service key.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function Environment Variables Encrypted with Customer-Managed KMS Key"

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
def classify_error(e, context=""):
    """
    Turns a ClientError into a short, human-readable evidence string.
    One place to maintain error meaning -> no repeated try/except sprawl.
    """
    code = e.response.get("Error", {}).get("Code", "Unknown")
    friendly = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AccessDeniedException": "Access denied - insufficient permissions",
        "UnauthorizedOperation": "Not authorized to perform this operation",
        "ResourceNotFoundException": "Resource not found (may have been deleted)",
        "ThrottlingException": "Request throttled by AWS API",
        "Throttling": "Request throttled by AWS API",
        "InvalidClientTokenId": "Invalid credentials for this region/account",
    }.get(code, f"AWS error ({code})")
    return f"{context}: {friendly}" if context else friendly


def is_customer_managed_key(kms_client, key_arn):
    """
    Returns True only if the given KMS key is customer-managed.
    Raises ClientError upward so the caller can classify/skip cleanly.
    """
    key_info = kms_client.describe_key(KeyId=key_arn)["KeyMetadata"]
    return key_info.get("KeyManager") == "CUSTOMER"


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
            lambda_client = session.client("lambda", region_name=region)
            kms_client = session.client("kms", region_name=region)
            paginator = lambda_client.get_paginator("list_functions")
            functions = []
            for page in paginator.paginate():
                functions.extend(page.get("Functions", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e, "Region-level failure"),
            })
            continue

        for func in tqdm(functions, desc=f"  {region} functions", leave=False):
            total_checked += 1
            name = func.get("FunctionName", "N/A")
            arn = func.get("FunctionArn", "N/A")
            env_vars = func.get("Environment", {}).get("Variables", {})
            kms_key_arn = func.get("KMSKeyArn")

            # No env vars -> control not applicable to this function
            if not env_vars:
                skipped += 1
                results.append({
                    "Region": region,
                    "ResourceId": name,
                    "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": "No environment variables configured - control not applicable",
                })
                continue

            # Env vars exist but no CMK attached -> default AWS-managed key in use
            if not kms_key_arn:
                non_compliant += 1
                results.append({
                    "Region": region,
                    "ResourceId": name,
                    "ResourceArn": arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "Environment variables encrypted with default AWS-managed key (no CMK attached)",
                })
                continue

            # A key ARN is attached -> verify it is actually customer-managed
            try:
                if is_customer_managed_key(kms_client, kms_key_arn):
                    compliant += 1
                    results.append({
                        "Region": region,
                        "ResourceId": name,
                        "ResourceArn": arn,
                        "Status": "COMPLIANT",
                        "Evidence": f"Environment variables encrypted with customer-managed key: {kms_key_arn}",
                    })
                else:
                    non_compliant += 1
                    results.append({
                        "Region": region,
                        "ResourceId": name,
                        "ResourceArn": arn,
                        "Status": "NON_COMPLIANT",
                        "Evidence": f"Attached KMS key is AWS-managed, not customer-managed: {kms_key_arn}",
                    })
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "ResourceId": name,
                    "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e, "KMS lookup failed"),
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"lambda_env_kms_cmk_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"],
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
    account_id = get_account_id(session)

    print("=" * 70)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 70)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    filename = write_csv(account_id, results)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)
    print(f"Control        : {CONTROL_NAME}")
    print(f"Account        : {account_id}")
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {filename}")
    print("=" * 70)


if __name__ == "__main__":
    main()