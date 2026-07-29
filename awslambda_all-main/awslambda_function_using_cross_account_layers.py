#!/usr/bin/env python3
"""
Control: Lambda functions must not use cross-account Lambda layers.

A Lambda layer ARN embeds the account that owns it:
    arn:aws:lambda:<region>:<account-id>:layer:<layer-name>:<version>

If a function's layer ARN belongs to an account other than the one being
scanned, that function is flagged NON_COMPLIANT.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function - No Cross-Account Layers"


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
        "AccessDeniedException": "Access denied for Lambda API in this region",
        "UnrecognizedClientException": "Region not enabled for this account",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS, skipped after retry",
    }
    return known.get(code, f"AWS error ({code})")


def get_layer_account_id(layer_arn):
    """Extract the account ID segment from a layer ARN. None if malformed."""
    parts = layer_arn.split(":")
    return parts[4] if len(parts) >= 6 else None


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("lambda", region_name=region)
            functions = []
            for page in client.get_paginator("list_functions").paginate():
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

        for fn in tqdm(functions, desc=f"  {region}", leave=False):
            total_checked += 1
            fn_name = fn.get("FunctionName", "N/A")
            fn_arn = fn.get("FunctionArn", "N/A")
            layers = fn.get("Layers", [])

            if not layers:
                compliant += 1
                results.append({
                    "Region": region, "FunctionName": fn_name, "FunctionArn": fn_arn,
                    "Status": "COMPLIANT",
                    "Evidence": "Function does not use any Lambda layers",
                })
                continue

            cross_account, unparseable = [], []
            for layer in layers:
                arn = layer.get("Arn", "")
                owner = get_layer_account_id(arn)
                if owner is None:
                    unparseable.append(arn)
                elif owner != account_id:
                    cross_account.append(arn)

            if cross_account:
                non_compliant += 1
                status, evidence = "NON_COMPLIANT", (
                    f"Uses cross-account layer(s): {', '.join(cross_account)}"
                )
            elif unparseable:
                skipped += 1
                status, evidence = "SKIPPED", (
                    f"Could not parse layer ARN(s): {', '.join(unparseable)}"
                )
            else:
                compliant += 1
                status, evidence = "COMPLIANT", "All attached layers belong to this account"

            results.append({
                "Region": region, "FunctionName": fn_name, "FunctionArn": fn_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"lambda_cross_account_layers_{account_id}.csv"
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
        description="Control: Lambda functions must not use cross-account layers"
    )
    parser.add_argument("-R", "--role-arn", help="Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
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