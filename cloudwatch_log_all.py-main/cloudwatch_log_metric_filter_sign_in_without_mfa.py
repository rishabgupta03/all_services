#!/usr/bin/env python3
"""
CONTROL : CloudWatch Log Metric Filter and Alarm Exist for
          Management Console Sign-in Without MFA
STANDARD: CIS AWS Foundations Benchmark (control 3.2)
SCOPE   : Global (CloudTrail + CloudWatch are evaluated per region;
          we scan every enabled region for a qualifying trail/alarm pair)
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch Metric Filter and Alarm — Console Sign-in Without MFA"
CSV_COLUMNS  = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

# ------------------------------------------------------------------
# Tiny helper: normalise a ClientError into a short readable string
# ------------------------------------------------------------------
def _err(e: ClientError) -> str:
    code = e.response["Error"]["Code"]
    msg  = e.response["Error"]["Message"]
    return f"{code}: {msg}"

def _skipped(reason: str) -> dict:
    return {"status": "SKIPPED", "evidence": reason}

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn: str | None = None) -> boto3.Session:
    if role_arn:
        sts      = boto3.Session().client("sts")
        assumed  = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        c        = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id     = c["AccessKeyId"],
            aws_secret_access_key = c["SecretAccessKey"],
            aws_session_token     = c["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session: boto3.Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name="us-east-1")
    all_regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in all_regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS  (pure logic — no AWS calls, easy to unit-test)
# ==================================================

# CIS 3.2 filter pattern (exact or semantically equivalent)
REQUIRED_PATTERN = (
    '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }'
)

def _pattern_matches(pattern: str) -> bool:
    """
    Return True if the metric-filter pattern captures console logins
    where MFA was NOT used.  We accept the exact CIS pattern or a
    functionally identical variant that checks both conditions.
    """
    p = pattern.replace(" ", "").lower()
    has_console_login = '"consoleslogin"' in p or '"consolelogin"' in p
    excludes_mfa      = (
        '"yes"' in p and (
            "mfaused!=" in p or
            "mfaused =" in p and '"no"' in p
        )
    ) or (
        "mfaused" in p and "!=" in p and ('"yes"' in p)
    )
    return has_console_login and excludes_mfa


def _find_qualifying_filter(
    logs_client,
    log_group_name: str,
) -> dict | None:
    """
    Return the first metric filter on *log_group_name* whose pattern
    matches the MFA-less sign-in condition, or None.
    """
    try:
        paginator = logs_client.get_paginator("describe_metric_filters")
        for page in paginator.paginate(logGroupName=log_group_name):
            for f in page.get("metricFilters", []):
                if _pattern_matches(f.get("filterPattern", "")):
                    return f
    except ClientError as e:
        if e.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
            return None
        raise
    return None


def _alarm_exists_for_metric(cw_client, namespace: str, metric_name: str) -> dict | None:
    """
    Return the first alarm that targets (namespace, metric_name) and
    has at least one SNS action, or None.
    """
    try:
        paginator = cw_client.get_paginator("describe_alarms_for_metric")
        for page in paginator.paginate(MetricName=metric_name, Namespace=namespace):
            for alarm in page.get("MetricAlarms", []):
                if alarm.get("AlarmActions"):
                    return alarm
    except ClientError as e:
        if e.response["Error"]["Code"] == "AccessDeniedException":
            return None
        raise
    return None


# ==================================================
# CONTROL LOGIC
# ==================================================

def _evaluate_region(
    session    : boto3.Session,
    account_id : str,
    region     : str,
) -> list[dict]:
    """
    For one region:
      1. List multi-region CloudTrail trails whose home region is here
         (or single-region trails in this region).
      2. For each trail that has CloudWatch Logs enabled, check whether
         the log group has a qualifying metric filter AND a linked alarm
         with at least one notification action.
    Returns a list of result rows.
    """
    rows = []

    # ── clients ──────────────────────────────────────────────────────
    try:
        ct_client   = session.client("cloudtrail",       region_name=region)
        logs_client = session.client("logs",             region_name=region)
        cw_client   = session.client("cloudwatch",       region_name=region)
    except ClientError as e:
        rows.append({
            "Account"     : account_id,
            "Region"      : region,
            "ResourceId"  : "N/A",
            "ResourceArn" : "N/A",
            "Status"      : "SKIPPED",
            "Evidence"    : f"Could not create clients: {_err(e)}",
        })
        return rows

    # ── list trails ──────────────────────────────────────────────────
    try:
        trails = ct_client.describe_trails(includeShadowTrails=False).get("trailList", [])
    except ClientError as e:
        rows.append({
            "Account"     : account_id,
            "Region"      : region,
            "ResourceId"  : "N/A",
            "ResourceArn" : "N/A",
            "Status"      : "SKIPPED",
            "Evidence"    : f"describe_trails failed: {_err(e)}",
        })
        return rows

    if not trails:
        rows.append({
            "Account"     : account_id,
            "Region"      : region,
            "ResourceId"  : "N/A",
            "ResourceArn" : "N/A",
            "Status"      : "NON_COMPLIANT",
            "Evidence"    : "No CloudTrail trails found in this region.",
        })
        return rows

    # ── evaluate each trail ──────────────────────────────────────────
    for trail in tqdm(trails, desc=f"  {region} trails", leave=False):
        trail_name = trail.get("Name", "unknown")
        trail_arn  = trail.get("TrailARN", "N/A")
        log_group  = trail.get("CloudWatchLogsLogGroupArn", "")

        # ── trail must have CW Logs configured ───────────────────────
        if not log_group:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "NON_COMPLIANT",
                "Evidence"    : "Trail has no CloudWatch Logs log group configured.",
            })
            continue

        # ARN format: arn:aws:logs:region:acct:log-group:NAME:*
        # Strip trailing :* if present to get just the name
        log_group_name = log_group.rstrip(":*").rsplit(":", 1)[-1]

        # ── look for a qualifying metric filter ──────────────────────
        try:
            mf = _find_qualifying_filter(logs_client, log_group_name)
        except ClientError as e:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "SKIPPED",
                "Evidence"    : f"describe_metric_filters failed: {_err(e)}",
            })
            continue

        if not mf:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "NON_COMPLIANT",
                "Evidence"    : (
                    f"No metric filter matching the MFA-less sign-in pattern "
                    f"found on log group '{log_group_name}'."
                ),
            })
            continue

        # ── check that a notifying alarm exists for the metric ───────
        mf_name   = mf.get("filterName", "unknown-filter")
        xforms    = mf.get("metricTransformations", [])
        namespace = xforms[0].get("metricNamespace", "") if xforms else ""
        metric    = xforms[0].get("metricName", "")      if xforms else ""

        if not metric:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "NON_COMPLIANT",
                "Evidence"    : (
                    f"Metric filter '{mf_name}' has no metric transformation defined."
                ),
            })
            continue

        try:
            alarm = _alarm_exists_for_metric(cw_client, namespace, metric)
        except ClientError as e:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "SKIPPED",
                "Evidence"    : f"describe_alarms_for_metric failed: {_err(e)}",
            })
            continue

        if not alarm:
            rows.append({
                "Account"     : account_id,
                "Region"      : region,
                "ResourceId"  : trail_name,
                "ResourceArn" : trail_arn,
                "Status"      : "NON_COMPLIANT",
                "Evidence"    : (
                    f"Metric filter '{mf_name}' → metric '{namespace}/{metric}' exists, "
                    f"but no CloudWatch alarm with a notification action targets it."
                ),
            })
            continue

        # ── all checks passed ─────────────────────────────────────────
        alarm_name = alarm.get("AlarmName", "unknown-alarm")
        alarm_arn  = alarm.get("AlarmArn",  "N/A")
        rows.append({
            "Account"     : account_id,
            "Region"      : region,
            "ResourceId"  : trail_name,
            "ResourceArn" : trail_arn,
            "Status"      : "COMPLIANT",
            "Evidence"    : (
                f"Metric filter '{mf_name}' with pattern matching MFA-less sign-in "
                f"found on log group '{log_group_name}'. "
                f"Alarm '{alarm_name}' ({alarm_arn}) exists with notification actions."
            ),
        })

    return rows


def check_control(session: boto3.Session):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    all_results  : list[dict] = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        rows = _evaluate_region(session, account_id, region)
        for row in rows:
            all_results.append(row)
            s = row["Status"]
            if s == "COMPLIANT":
                total_checked += 1
                compliant     += 1
            elif s == "NON_COMPLIANT":
                total_checked += 1
                non_compliant += 1
            else:
                skipped       += 1

    return account_id, all_results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results: list[dict], account_id: str) -> str:
    ts       = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"cloudwatch_mfa_signin_alarm_{account_id}_{ts}.csv"
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="CIS 3.2 — CloudWatch metric filter & alarm for console sign-in without MFA"
    )
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id, results, total_checked, compliant, non_compliant, skipped = check_control(session)

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print(f"""
====================================================
CONTROL : {CONTROL_NAME}
ACCOUNT : {account_id}
----------------------------------------------------
Total Checked  : {total_checked}
Compliant      : {compliant}
Non-Compliant  : {non_compliant}
Skipped        : {skipped}
----------------------------------------------------
Overall Status : {overall}
CSV Generated  : {csv_file}
====================================================
""")


if __name__ == "__main__":
    main()