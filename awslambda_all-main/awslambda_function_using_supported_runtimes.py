#!/usr/bin/env python3
"""
Control: Lambda functions must use a currently supported (non-deprecated) runtime.

IMPORTANT — read before running:
AWS does not expose an API that returns "which runtimes are currently supported."
This is documented only, here:
    https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
The DEPRECATED_RUNTIMES set below reflects that page as of mid-2026. AWS adds to
this list regularly (roughly every few months as language versions reach EOL),
so this set must be reviewed/updated against the docs before each audit cycle.
Treat it as a living allow/deny list, not a one-time constant.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function - Supported Runtime"

# Known deprecated / unsupported Lambda runtimes as of mid-2026.
# Update this against AWS's runtime deprecation table before running the audit.
DEPRECATED_RUNTIMES = {
    # Node.js
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x", "nodejs20.x",
    # Python
    "python2.7", "python3.6", "python3.7", "python3.8", "python3.9",
    # Ruby
    "ruby2.5", "ruby2.7",
    # Java
    "java8",
    # .NET
    "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0", "dotnet6",
    # Go (custom runtime now, managed go1.x retired)
    "go1.x",
    # Bare "provided" (non AL2/AL2023) custom runtime base
    "provided",
}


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


def evaluate_runtime(fn):
    """Return (status, evidence) for a single function dict from list_functions."""
    if fn.get("PackageType") == "Image":
        return "SKIPPED", "Container image function; no managed runtime to evaluate"

    runtime = fn.get("Runtime")
    if not runtime:
        return "SKIPPED", "Runtime field missing or empty for a Zip-packaged function"

    if runtime in DEPRECATED_RUNTIMES:
        return "NON_COMPLIANT", f"Runtime '{runtime}' is deprecated / no longer supported by AWS Lambda"

    return "COMPLIANT", f"Runtime '{runtime}' is currently supported by AWS Lambda"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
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

            status, evidence = evaluate_runtime(fn)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "FunctionName": fn_name, "FunctionArn": fn_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"lambda_supported_runtime_{account_id}.csv"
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
        description="Control: Lambda functions must use a supported runtime"
    )
    parser.add_argument("-R", "--role-arn", help="Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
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