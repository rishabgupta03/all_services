#!/usr/bin/env python3
"""
Control : Lambda Function URL CORS Does Not Allow Wildcard Origins (*)
Checks every Function URL configuration (across all qualifiers - $LATEST
and any aliases) attached to each Lambda function, and flags any CORS
AllowOrigins entry containing a wildcard character, including exact "*"
and subdomain-wildcard patterns like "https://*.example.com".
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function URL CORS Does Not Allow Wildcard Origins (*)"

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


def list_function_url_configs(lambda_client, function_name):
    """Manually paginates list_function_url_configs (no built-in paginator)."""
    configs = []
    marker = None
    while True:
        kwargs = {"FunctionName": function_name}
        if marker:
            kwargs["Marker"] = marker
        resp = lambda_client.list_function_url_configs(**kwargs)
        configs.extend(resp.get("FunctionUrlConfigs", []))
        marker = resp.get("NextMarker")
        if not marker:
            break
    return configs


def find_wildcard_origins(url_configs):
    """
    Checks every Function URL config's CORS AllowOrigins for a wildcard
    character. Returns a list of "identifier: [origins]" findings.
    """
    findings = []
    for cfg in url_configs:
        cors = cfg.get("Cors") or {}
        allow_origins = cors.get("AllowOrigins", [])
        wildcard_origins = [o for o in allow_origins if "*" in o]
        if wildcard_origins:
            identifier = cfg.get("FunctionArn", "unknown-qualifier")
            findings.append(f"{identifier}: {wildcard_origins}")
    return findings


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

            try:
                url_configs = list_function_url_configs(lambda_client, name)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e, "Unable to retrieve function URL configs"),
                })
                continue

            if not url_configs:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": "No function URL configured - control not applicable",
                })
                continue

            wildcard_findings = find_wildcard_origins(url_configs)
            if wildcard_findings:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = "Wildcard origin(s) found in CORS config: " + "; ".join(wildcard_findings)
            else:
                compliant += 1
                status = "COMPLIANT"
                evidence = f"No wildcard origins across {len(url_configs)} function URL configuration(s)"

            results.append({
                "Region": region,
                "ResourceId": name,
                "ResourceArn": arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"lambda_url_cors_no_wildcard_{account_id}.csv"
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