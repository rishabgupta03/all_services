#!/usr/bin/env python3
"""
Control: API Gateway REST API stage has logging enabled.

Two independent logging mechanisms exist at the stage level, either of
which satisfies this control:
  - Access logging: accessLogSettings.destinationArn is set.
  - Execution logging: methodSettings (keyed by "resourcePath/httpMethod",
    e.g. "*/*" for the catch-all default) has loggingLevel of INFO or
    ERROR for at least one entry.
Both fields are already present on the Stage objects returned by
get_stages, so no extra per-stage API call is needed.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "API Gateway REST API Stage Has Logging Enabled"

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
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "TooManyRequestsException": "Throttled by AWS API - request rate exceeded",
        "NotFoundException": "REST API or stage not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def build_stage_arn(region, account_id, api_id, stage_name):
    return f"arn:aws:apigateway:{region}::/restapis/{api_id}/stages/{stage_name}"


def evaluate_stage(stage):
    """Return (status, evidence) for one REST API stage's logging config."""
    access_log = stage.get("accessLogSettings", {})
    access_log_arn = access_log.get("destinationArn")

    method_settings = stage.get("methodSettings", {})
    execution_logging = [
        (path, ms.get("loggingLevel"))
        for path, ms in method_settings.items()
        if ms.get("loggingLevel") in ("INFO", "ERROR")
    ]

    if access_log_arn and execution_logging:
        levels = ", ".join(f"{p}={lvl}" for p, lvl in execution_logging)
        return "COMPLIANT", f"Access logging enabled (destination: {access_log_arn}) and execution logging enabled ({levels})"

    if access_log_arn:
        return "COMPLIANT", f"Access logging enabled (destination: {access_log_arn})"

    if execution_logging:
        levels = ", ".join(f"{p}={lvl}" for p, lvl in execution_logging)
        return "COMPLIANT", f"Execution logging enabled ({levels})"

    return "NON_COMPLIANT", "Neither access logging nor execution logging is enabled for this stage"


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
            client = session.client("apigateway", region_name=region)
            apis = []
            for page in client.get_paginator("get_rest_apis").paginate():
                apis.extend(page.get("items", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "API Gateway endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "StageName": "N/A", "StageArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "StageName": "N/A", "StageArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for api in tqdm(apis, desc=f"  {region}", leave=False):
            api_id = api.get("id", "N/A")
            api_name = api.get("name", "N/A")

            try:
                stages = client.get_stages(restApiId=api_id).get("item", [])
            except ClientError as e:
                _, reason = classify_error(e)
                skipped += 1
                results.append({
                    "Region": region, "StageName": f"{api_name} (all stages)", "StageArn": "N/A",
                    "Status": "SKIPPED", "Evidence": f"Could not fetch stages: {reason}",
                })
                continue

            for stage in stages:
                total_checked += 1
                stage_name = stage.get("stageName", "N/A")
                stage_arn = build_stage_arn(region, account_id, api_id, stage_name)
                stage_label = f"{api_name}/{stage_name}"

                try:
                    status, evidence = evaluate_stage(stage)
                    if status == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                except Exception as e:
                    status = "SKIPPED"
                    evidence = f"Could not evaluate stage: {e}"
                    skipped += 1

                results.append({
                    "Region": region, "StageName": stage_label, "StageArn": stage_arn,
                    "Status": status, "Evidence": evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"apigateway_logging_enabled_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "StageName", "StageArn", "Status", "Evidence"]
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