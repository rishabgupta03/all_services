#!/usr/bin/env python3
"""
Control : Lambda Function Invoke API Calls are Recorded by CloudTrail
Lambda Invoke calls are CloudTrail *data events*, which are not logged by
default. This script determines, account-wide, whether any actively-logging
CloudTrail trail has data-event logging enabled for Lambda functions, and
then checks each function in each region against that coverage.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function Invoke API Calls are Recorded by CloudTrail"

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
        "TrailNotFoundException": "Trail not found (may have been deleted)",
    }.get(code, f"AWS error ({code})")
    return f"{context}: {friendly}" if context else friendly


def get_lambda_cloudtrail_coverage(session):
    """
    Determines account-wide CloudTrail data-event coverage for Lambda Invoke
    calls, checking both basic and advanced event selectors.

    Returns:
        covers_all (bool)   - True if some active trail logs data events for
                               ALL Lambda functions.
        covered_arns (set)  - Specific function ARNs explicitly covered
                               (used when covers_all is False).
        error (str or None) - Set if coverage could not be determined at all
                               (e.g. account-wide access denied).
    """
    covered_arns = set()
    covers_all = False

    try:
        ct = session.client("cloudtrail", region_name="us-east-1")
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as e:
        return False, covered_arns, classify_error(e, "CloudTrail lookup failed")

    for trail in trails:
        trail_arn = trail.get("TrailARN")
        home_region = trail.get("HomeRegion", "us-east-1")
        try:
            ct_home = session.client("cloudtrail", region_name=home_region)
            if not ct_home.get_trail_status(Name=trail_arn).get("IsLogging"):
                continue
            selectors = ct_home.get_event_selectors(TrailName=trail_arn)
        except ClientError:
            # One unreadable trail shouldn't block coverage from the rest
            continue

        # --- Basic event selectors ---
        for sel in selectors.get("EventSelectors", []):
            for res in sel.get("DataResources", []):
                if res.get("Type") == "AWS::Lambda::Function":
                    values = res.get("Values", [])
                    if any(v == "arn:aws:lambda" for v in values):
                        covers_all = True
                    else:
                        covered_arns.update(values)

        # --- Advanced event selectors ---
        for sel in selectors.get("AdvancedEventSelectors", []):
            fields = {f["Field"]: f for f in sel.get("FieldSelectors", [])}
            category = fields.get("eventCategory", {})
            res_type = fields.get("resources.type", {})
            if "Data" in category.get("Equals", []) and \
               "AWS::Lambda::Function" in res_type.get("Equals", []):
                arn_field = fields.get("resources.ARN")
                if not arn_field:
                    covers_all = True  # no ARN filter = covers every function
                else:
                    covered_arns.update(arn_field.get("Equals", []))
                    covered_arns.update(arn_field.get("StartsWith", []))

    return covers_all, covered_arns, None


def is_arn_covered(arn, covers_all, covered_arns):
    if covers_all:
        return True
    if arn in covered_arns:
        return True
    return any(arn.startswith(prefix) for prefix in covered_arns)


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    print("\nDetermining account-wide CloudTrail coverage for Lambda Invoke...")
    covers_all, covered_arns, coverage_error = get_lambda_cloudtrail_coverage(session)
    if coverage_error:
        print(f"  WARNING: {coverage_error}")
    elif covers_all:
        print("  Result: A trail logs data events for ALL Lambda functions.")
    else:
        print(f"  Result: {len(covered_arns)} specific function(s) explicitly covered.")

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

            if coverage_error:
                skipped += 1
                status = "SKIPPED"
                evidence = coverage_error
            elif is_arn_covered(arn, covers_all, covered_arns):
                compliant += 1
                status = "COMPLIANT"
                evidence = (
                    "Covered by a trail logging data events for all Lambda functions"
                    if covers_all else
                    "Explicitly covered by a trail's Lambda data-event selector"
                )
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = "No active trail logs Invoke data events for this function"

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
    filename = f"lambda_invoke_cloudtrail_{account_id}.csv"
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