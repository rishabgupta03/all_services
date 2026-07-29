#!/usr/bin/env python3
"""
Control: S3 Multi-Region Access Point Has All Block Public Access Settings Enabled
Checks every S3 Multi-Region Access Point (MRAP) in the account to verify
all four Block Public Access (BPA) settings are enabled:
  - BlockPublicAcls
  - IgnorePublicAcls
  - BlockPublicPolicy
  - RestrictPublicBuckets

IMPORTANT NOTE ON SCOPE:
Multi-Region Access Points are ACCOUNT-LEVEL GLOBAL resources - they are
not regional. MRAPs are always created and managed via the S3 Control API
using the us-east-1 endpoint regardless of which regions the underlying
buckets are in. This script therefore does NOT loop over regions for MRAP
enumeration - it makes a single global S3 Control API call.

This control checks the MRAP's OWN Block Public Access settings. These are
independent of:
  - The underlying buckets' BPA settings
  - The account-level S3 BPA settings
All three layers can and should be independently enforced.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "S3 Multi-Region Access Point Has All Block Public Access Settings Enabled"

BPA_FIELDS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]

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
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "NoSuchMultiRegionAccessPoint": "MRAP not found (may have been deleted mid-scan)",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidRequest": "Invalid request - check IAM permissions for s3:GetMultiRegionAccessPoint",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_bpa(bpa_config, mrap_name):
    """
    Returns (status, evidence) based on the MRAP's PublicAccessBlock config.
    All four settings must be True to be compliant.
    """
    if not bpa_config:
        return "NON_COMPLIANT", "No PublicAccessBlock configuration found on MRAP - all BPA settings are effectively disabled"

    failed = []
    passed = []
    for field in BPA_FIELDS:
        if bpa_config.get(field) is True:
            passed.append(field)
        else:
            failed.append(f"{field}={bpa_config.get(field, 'not set')}")

    if not failed:
        return "COMPLIANT", "All four Block Public Access settings are enabled: " + ", ".join(passed)

    return "NON_COMPLIANT", f"The following BPA settings are not enabled: {', '.join(failed)}"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    # MRAPs are global - s3control always uses us-east-1 endpoint
    try:
        client = session.client("s3control", region_name="us-east-1")
    except ClientError as e:
        skipped += 1
        results.append({
            "MRAPName": "N/A", "MRAPAlias": "N/A", "MRAPArn": "N/A",
            "Status": "SKIPPED", "Evidence": classify_error(e),
        })
        return results, total_checked, compliant, non_compliant, skipped

    # List all MRAPs (paginated) - account-level global resource
    try:
        mraps = []
        paginator = client.get_paginator("list_multi_region_access_points")
        for page in paginator.paginate(AccountId=account_id):
            mraps.extend(page.get("AccessPoints", []))
    except ClientError as e:
        skipped += 1
        results.append({
            "MRAPName": "N/A", "MRAPAlias": "N/A", "MRAPArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list Multi-Region Access Points - {classify_error(e)}",
        })
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nMulti-Region Access Points Found: {len(mraps)}\n")

    if not mraps:
        # No MRAPs in account - nothing to evaluate, not a finding
        return results, total_checked, compliant, non_compliant, skipped

    for mrap in tqdm(mraps, desc="Scanning MRAPs"):
        mrap_name = mrap.get("Name", "N/A")
        mrap_alias = mrap.get("Alias", "N/A")
        mrap_arn = f"arn:aws:s3::{account_id}:accesspoint/{mrap_alias}"
        total_checked += 1

        # PublicAccessBlock is returned in the list response. If absent,
        # fetch it explicitly via get_multi_region_access_point.
        bpa_config = mrap.get("PublicAccessBlock")

        if bpa_config is None:
            try:
                detail = client.get_multi_region_access_point(
                    AccountId=account_id, Name=mrap_name
                ).get("AccessPoint", {})
                bpa_config = detail.get("PublicAccessBlock")
            except ClientError as e:
                skipped += 1
                results.append({
                    "MRAPName": mrap_name, "MRAPAlias": mrap_alias, "MRAPArn": mrap_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not fetch MRAP detail - {classify_error(e)}",
                })
                continue

        status, evidence = evaluate_bpa(bpa_config, mrap_name)

        if status == "COMPLIANT":
            compliant += 1
        else:
            non_compliant += 1

        results.append({
            "MRAPName": mrap_name, "MRAPAlias": mrap_alias, "MRAPArn": mrap_arn,
            "Status": status, "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"s3_mrap_block_public_access_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "MRAPName", "MRAPAlias", "MRAPArn", "Status", "Evidence"]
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