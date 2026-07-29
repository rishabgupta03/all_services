#!/usr/bin/env python3
"""
CONTROL : Account Has a CloudWatch Logs Metric Filter and Alarm
          for Root Account Usage
STANDARD: CIS AWS Foundations Benchmark (control 3.3)
SCOPE   : All enabled regions (CloudTrail + CloudWatch evaluated per region)
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch Metric Filter and Alarm — Root Account Usage"
CSV_COLUMNS  = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]


# ------------------------------------------------------------------
# Tiny helper: normalise a ClientError into a short readable string
# ------------------------------------------------------------------
def _err(e: ClientError) -> str:
    code = e.response["Error"]["Code"]
    msg  = e.response["Error"]["Message"]
    return f"{code}: {msg}"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn: str | None = None) -> boto3.Session:
    if role_arn:
        sts     = boto3.Session().client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        c       = assumed["Credentials"]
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
# HELPERS
# ==================================================

# CIS 3.3 — canonical pattern components that must be present.
# The filter must identify events where the invoking principal is root
# AND exclude AWS service-triggered root events (isMFAAuthenticated check
# is optional per CIS but userIdentity.type = Root is mandatory).
#
# Accepted patterns include the exact CIS form:
#   { $.userIdentity.type = "Root" &&
#     $.userIdentity.invokedBy NOT EXISTS &&
#     $.eventType != "AwsServiceEvent" }
# as well as simpler variants that still reliably identify root usage.
_ROOT_INDICATORS = [
    'useridentity.type',   # must reference the identity type
    '"root"',              # must match the Root principal
]
_ROOT_EXCLUDES = [
    # either excludes service events OR checks invokedBy does not exist
    # (both achieve the same goal of filtering noise)
    ('invokedby', 'not exists'),
    ('eventtype', 'awsserviceevent'),
]

def _pattern_matches(pattern: str) -> bool:
    """
    Return True if the filter pattern reliably captures root account
    activity per CIS 3.3.

    Rules:
      - Must reference userIdentity.type = "Root"
      - Must exclude AWS-service-triggered events via at least one of:
          * $.userIdentity.invokedBy NOT EXISTS
          * $.eventType != "AwsServiceEvent"
    """
    p = pattern.lower().replace(" ", "")

    # Must identify root principal
    if not all(indicator in p for indicator in _ROOT_INDICATORS):
        return False

    # Must exclude service-triggered noise (at least one exclusion method)
    has_exclusion = any(
        all(part in p for part in excl)
        for excl in _ROOT_EXCLUDES
    )
    return has_exclusion


def _find_qualifying_filter(logs_client, log_group_name: str) -> dict | None:
    """
    Return the first metric filter on *log_group_name* whose pattern
    matches root account usage per CIS 3.3, or None.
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
    has at least one SNS notification action, or None.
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
      1. List CloudTrail trails whose home region is here.
      2. For each trail with CloudWatch Logs enabled, verify:
           a. A metric filter exists whose pattern captures root account
              usage while excluding AWS-service-triggered events (CIS 3.3).
           b. A CloudWatch alarm with at least one SNS action targets
              the metric produced by that filter.
    Returns a list of result rows.
    """
    rows = []

    # ── clients ──────────────────────────────────────────────────────
    try:
        ct_client   = session.client("cloudtrail", region_name=region)
        logs_client = session.client("logs",        region_name=region)
        cw_client   = session.client("cloudwatch",  region_name=region)
    except ClientError as e:
        rows.append({
            "Account": account_id, "Region": region,
            "ResourceId": "N/A", "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not create clients: {_err(e)}",
        })
        return rows

    # ── list trails ──────────────────────────────────────────────────
    try:
        trails = ct_client.describe_trails(includeShadowTrails=False).get("trailList", [])
    except ClientError as e:
        rows.append({
            "Account": account_id, "Region": region,
            "ResourceId": "N/A", "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"describe_trails failed: {_err(e)}",
        })
        return rows

    if not trails:
        rows.append({
            "Account": account_id, "Region": region,
            "ResourceId": "N/A", "ResourceArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": "No CloudTrail trails found in this region.",
        })
        return rows

    # ── evaluate each trail ──────────────────────────────────────────
    for trail in tqdm(trails, desc=f"  {region} trails", leave=False):
        trail_name = trail.get("Name", "unknown")
        trail_arn  = trail.get("TrailARN", "N/A")
        log_group  = trail.get("CloudWatchLogsLogGroupArn", "")

        if not log_group:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": "Trail has no CloudWatch Logs log group configured.",
            })
            continue

        # ARN format: arn:aws:logs:region:acct:log-group:NAME:*
        log_group_name = log_group.rstrip(":*").rsplit(":", 1)[-1]

        # ── metric filter check ───────────────────────────────────────
        try:
            mf = _find_qualifying_filter(logs_client, log_group_name)
        except ClientError as e:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "SKIPPED",
                "Evidence": f"describe_metric_filters failed: {_err(e)}",
            })
            continue

        if not mf:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": (
                    f"No metric filter matching root account usage "
                    f"(userIdentity.type = Root, excluding AWS-service-triggered events) "
                    f"found on log group '{log_group_name}'."
                ),
            })
            continue

        # ── alarm check ───────────────────────────────────────────────
        mf_name   = mf.get("filterName", "unknown-filter")
        xforms    = mf.get("metricTransformations", [])
        namespace = xforms[0].get("metricNamespace", "") if xforms else ""
        metric    = xforms[0].get("metricName", "")      if xforms else ""

        if not metric:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": f"Metric filter '{mf_name}' has no metric transformation defined.",
            })
            continue

        try:
            alarm = _alarm_exists_for_metric(cw_client, namespace, metric)
        except ClientError as e:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "SKIPPED",
                "Evidence": f"describe_alarms_for_metric failed: {_err(e)}",
            })
            continue

        if not alarm:
            rows.append({
                "Account": account_id, "Region": region,
                "ResourceId": trail_name, "ResourceArn": trail_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": (
                    f"Metric filter '{mf_name}' → metric '{namespace}/{metric}' exists, "
                    f"but no CloudWatch alarm with a notification action targets it."
                ),
            })
            continue

        # ── all checks passed ─────────────────────────────────────────
        alarm_name = alarm.get("AlarmName", "unknown-alarm")
        alarm_arn  = alarm.get("AlarmArn",  "N/A")
        rows.append({
            "Account": account_id, "Region": region,
            "ResourceId": trail_name, "ResourceArn": trail_arn,
            "Status": "COMPLIANT",
            "Evidence": (
                f"Metric filter '{mf_name}' capturing root account usage "
                f"(userIdentity.type = Root, excluding service-triggered events) "
                f"found on log group '{log_group_name}'. "
                f"Alarm '{alarm_name}' ({alarm_arn}) exists with notification actions."
            ),
        })

    return rows


def check_control(session: boto3.Session):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    all_results   : list[dict] = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        for row in _evaluate_region(session, account_id, region):
            all_results.append(row)
            s = row["Status"]
            if s == "COMPLIANT":
                total_checked += 1
                compliant     += 1
            elif s == "NON_COMPLIANT":
                total_checked += 1
                non_compliant += 1
            else:
                skipped += 1

    return account_id, all_results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results: list[dict], account_id: str) -> str:
    ts       = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"cloudwatch_root_usage_alarm_{account_id}_{ts}.csv"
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
        description="CIS 3.3 — CloudWatch metric filter & alarm for root account usage"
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