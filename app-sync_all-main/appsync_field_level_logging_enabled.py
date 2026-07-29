#!/usr/bin/env python3
"""
Control : AWS AppSync API has field-level logging set to ALL or ERROR

Logic   :
  For every AppSync GraphQL API in every enabled region:
  - Read logConfig.fieldLogLevel from list_graphql_apis response
  - fieldLogLevel = ALL   → COMPLIANT
  - fieldLogLevel = ERROR → COMPLIANT
  - fieldLogLevel = NONE  → NON_COMPLIANT  (logging off)
  - fieldLogLevel = INFO  → NON_COMPLIANT  (insufficient detail)
  - fieldLogLevel = DEBUG → NON_COMPLIANT  (insufficient detail)
  - logConfig absent      → NON_COMPLIANT  (logging never configured)
  - MERGED API type       → SKIPPED        (merged APIs inherit from source APIs,
                                            they do not have their own logConfig)

  Valid fieldLogLevel values (as of 2024):
    NONE, ERROR, ALL (original 3)
    INFO, DEBUG      (added Sep 2024 — not compliant for this control)

  AppSync is a regional service — each region is scanned independently.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME    = "AWS AppSync API has field-level logging set to ALL or ERROR"
COMPLIANT_LEVELS = {"ALL", "ERROR"}


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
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
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def list_all_apis(client):
    """Paginate list_graphql_apis and return all API dicts."""
    apis      = []
    paginator = client.get_paginator("list_graphql_apis")
    for page in paginator.paginate():
        apis.extend(page.get("graphqlApis", []))
    return apis


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client = session.client("appsync", region_name=region)
            apis   = list_all_apis(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A", "N/A",
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        # No APIs in this region — nothing to evaluate
        if not apis:
            continue

        for api in tqdm(apis, desc=f"  {region}", leave=False):
            api_name = api.get("name", "N/A")
            api_id   = api.get("apiId", "N/A")
            api_arn  = api.get("arn", "N/A")
            api_type = api.get("apiType", "GRAPHQL")   # GRAPHQL or MERGED

            # ── MERGED APIs do not have their own logConfig ────────────
            if api_type == "MERGED":
                skipped += 1
                results.append(_row(
                    account_id, region, api_name, api_id, api_arn,
                    api_type, "N/A", "SKIPPED",
                    f"API '{api_name}' is a MERGED API — field-level logging "
                    "is configured on the source APIs, not the merged API itself.",
                ))
                continue

            total_checked += 1
            log_config  = api.get("logConfig")

            # ── logConfig absent → logging never configured ────────────
            if not log_config:
                non_compliant += 1
                results.append(_row(
                    account_id, region, api_name, api_id, api_arn,
                    api_type, "NOT_CONFIGURED", "NON_COMPLIANT",
                    f"API '{api_name}' has no logConfig — field-level logging "
                    "has never been configured. Set fieldLogLevel to ERROR or "
                    "ALL and provide a CloudWatch Logs IAM role ARN.",
                ))
                continue

            field_log_level = log_config.get("fieldLogLevel", "NONE")
            cw_role_arn     = log_config.get("cloudWatchLogsRoleArn", "N/A")

            # ── Evaluate fieldLogLevel ─────────────────────────────────
            if field_log_level in COMPLIANT_LEVELS:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"fieldLogLevel='{field_log_level}' meets the control "
                    f"requirement (ALL or ERROR) for API '{api_name}' "
                    f"(apiId: {api_id}). "
                    f"CloudWatch role: {cw_role_arn}."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                if field_log_level == "NONE":
                    reason = (
                        "field-level logging is turned OFF — no field-level "
                        "logs are captured at all"
                    )
                elif field_log_level in ("INFO", "DEBUG"):
                    reason = (
                        f"'{field_log_level}' level does not capture sufficient "
                        "field-level detail required by this control — "
                        "use ERROR or ALL instead"
                    )
                else:
                    reason = (
                        f"unrecognised level '{field_log_level}' — "
                        "expected ALL or ERROR"
                    )
                evidence = (
                    f"fieldLogLevel='{field_log_level}' for API '{api_name}' "
                    f"(apiId: {api_id}) — {reason}. "
                    "Set fieldLogLevel to ERROR or ALL to comply."
                )

            results.append(_row(
                account_id, region, api_name, api_id, api_arn,
                api_type, field_log_level, status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, api_name, api_id, api_arn,
         api_type, field_log_level, status, evidence):
    return {
        "Account":        account,
        "Region":         region,
        "ApiName":        api_name,
        "ApiId":          api_id,
        "ResourceArn":    api_arn,
        "ApiType":        api_type,
        "FieldLogLevel":  field_log_level,
        "Status":         status,
        "Evidence":       evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appsync_field_level_logging_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ApiName", "ApiId", "ResourceArn",
        "ApiType", "FieldLogLevel", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: AppSync API field-level logging is ALL or ERROR"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()