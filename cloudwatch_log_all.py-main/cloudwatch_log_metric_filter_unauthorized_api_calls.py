#!/usr/bin/env python3
"""
Control: CloudWatch Logs Metric Filter and Alarm Exist for Unauthorized API Calls
Checks that each region has a CloudTrail trail whose log group has a metric filter
for unauthorized API calls and a CloudWatch alarm on that metric.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch Logs Metric Filter and Alarm for Unauthorized API Calls"

# Pattern variants that satisfy CIS / AWS Security Hub intent for unauthorized API calls.
# Any filter whose pattern contains all tokens of one variant is considered matching.
# CIS Benchmark 3.1 canonical pattern targets errorCode = AccessDenied or UnauthorizedOperation.
UNAUTHORIZED_API_PATTERN_TOKENS = [
    # CIS 3.1 canonical variant
    [
        "$.errorCode = \"*UnauthorizedOperation\"",
        "$.errorCode = \"AccessDenied*\"",
    ],
    # Common relaxed variant seen in AWS-managed rules
    [
        "errorCode",
        "UnauthorizedOperation",
        "AccessDenied",
    ],
    # Alternate quoting style
    [
        "UnauthorizedOperation",
        "AccessDenied",
    ],
]


# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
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
    all_regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in all_regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def _err_code(exc):
    """Extract error code string from a ClientError."""
    return exc.response["Error"]["Code"]


def _matches_unauthorized_pattern(filter_pattern):
    """Return True if the filter pattern contains tokens from any known unauthorized API call variant."""
    p = filter_pattern or ""
    for tokens in UNAUTHORIZED_API_PATTERN_TOKENS:
        if all(t in p for t in tokens):
            return True
    return False


def _get_trails_for_region(ct_client, region):
    """
    Return trails active in this region (home-region or multi-region).
    Returns (trails, err_code) — err_code is None on success.
    """
    try:
        trails = ct_client.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as e:
        return None, _err_code(e)

    active = [
        t for t in trails
        if t.get("HomeRegion") == region or t.get("IsMultiRegionTrail")
    ]
    return active, None


def _get_trail_status(ct_client, trail_arn):
    try:
        status = ct_client.get_trail_status(Name=trail_arn)
        return status.get("IsLogging", False), None
    except ClientError as e:
        return None, _err_code(e)


def _get_metric_filters(logs_client, log_group_name):
    filters = []
    try:
        paginator = logs_client.get_paginator("describe_metric_filters")
        for page in paginator.paginate(logGroupName=log_group_name):
            filters.extend(page.get("metricFilters", []))
        return filters, None
    except ClientError as e:
        return None, _err_code(e)


def _alarm_exists_for_metric(cw_client, metric_name, metric_namespace):
    try:
        resp = cw_client.describe_alarms_for_metric(
            MetricName=metric_name,
            Namespace=metric_namespace,
        )
        return bool(resp.get("MetricAlarms")), None
    except ClientError as e:
        return None, _err_code(e)


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    regions    = get_regions(session)
    results    = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        ct_client   = session.client("cloudtrail", region_name=region)
        logs_client = session.client("logs",        region_name=region)
        cw_client   = session.client("cloudwatch",  region_name=region)

        trails, err = _get_trails_for_region(ct_client, region)
        if err:
            skipped += 1
            results.append(_row(region, "N/A", "N/A", "SKIPPED",
                                f"describe_trails failed: {err}"))
            continue

        if not trails:
            total_checked += 1
            non_compliant += 1
            results.append(_row(region, "NO_TRAIL", "N/A", "NON_COMPLIANT",
                                "No CloudTrail trail active in this region"))
            continue

        for trail in tqdm(trails, desc=f"  {region} trails", leave=False):
            total_checked += 1
            trail_name = trail.get("Name", "Unknown")
            trail_arn  = trail.get("TrailARN", "N/A")

            # ── 1. Trail must be logging ──────────────────────────────────
            is_logging, err = _get_trail_status(ct_client, trail_arn)
            if err:
                skipped += 1
                total_checked -= 1
                results.append(_row(region, trail_name, trail_arn, "SKIPPED",
                                    f"get_trail_status failed: {err}"))
                continue

            if not is_logging:
                non_compliant += 1
                results.append(_row(region, trail_name, trail_arn, "NON_COMPLIANT",
                                    "Trail exists but IsLogging=False"))
                continue

            # ── 2. Trail must have a CloudWatch Logs log group ────────────
            log_group = trail.get("CloudWatchLogsLogGroupArn", "")
            if not log_group:
                non_compliant += 1
                results.append(_row(region, trail_name, trail_arn, "NON_COMPLIANT",
                                    "Trail has no CloudWatch Logs log group configured"))
                continue

            # ARN → group name: arn:aws:logs:region:acct:log-group:/name:*
            log_group_name = log_group.split(":log-group:")[-1].rstrip(":*")

            # ── 3. Log group must have a matching metric filter ───────────
            filters, err = _get_metric_filters(logs_client, log_group_name)
            if err:
                skipped += 1
                total_checked -= 1
                results.append(_row(region, trail_name, trail_arn, "SKIPPED",
                                    f"describe_metric_filters failed: {err}"))
                continue

            matching_filter = next(
                (f for f in filters if _matches_unauthorized_pattern(f.get("filterPattern", ""))),
                None,
            )
            if not matching_filter:
                non_compliant += 1
                results.append(_row(region, trail_name, trail_arn, "NON_COMPLIANT",
                                    f"No metric filter matching unauthorized API call pattern "
                                    f"found in log group '{log_group_name}'"))
                continue

            # ── 4. An alarm must exist for that metric ────────────────────
            metric_transforms = matching_filter.get("metricTransformations", [])
            if not metric_transforms:
                non_compliant += 1
                results.append(_row(region, trail_name, trail_arn, "NON_COMPLIANT",
                                    "Matching metric filter has no metricTransformations defined"))
                continue

            mt               = metric_transforms[0]
            metric_name      = mt.get("metricName", "")
            metric_namespace = mt.get("metricNamespace", "")

            alarm_found, err = _alarm_exists_for_metric(cw_client, metric_name, metric_namespace)
            if err:
                skipped += 1
                total_checked -= 1
                results.append(_row(region, trail_name, trail_arn, "SKIPPED",
                                    f"describe_alarms_for_metric failed: {err}"))
                continue

            if not alarm_found:
                non_compliant += 1
                results.append(_row(region, trail_name, trail_arn, "NON_COMPLIANT",
                                    f"Metric filter '{matching_filter['filterName']}' exists but "
                                    f"no alarm found for metric '{metric_namespace}/{metric_name}'"))
                continue

            # ── All checks passed ─────────────────────────────────────────
            compliant += 1
            results.append(_row(region, trail_name, trail_arn, "COMPLIANT",
                                 f"Trail logging=True; metric filter='{matching_filter['filterName']}'; "
                                 f"alarm on '{metric_namespace}/{metric_name}' exists"))

    return account_id, results, total_checked, compliant, non_compliant, skipped


def _row(region, resource_id, resource_arn, status, evidence):
    return {
        "Region":      region,
        "ResourceId":  resource_id,
        "ResourceArn": resource_arn,
        "Status":      status,
        "Evidence":    evidence,
    }


# ==================================================
# CSV
# ==================================================

def write_csv(account_id, results):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"cloudwatch_unauthorized_api_alarm_{account_id}_{ts}.csv"
    fieldnames = ["Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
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
        description=f"AWS Compliance: {CONTROL_NAME}"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id, results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 52)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("-" * 52)
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print("-" * 52)
    print(f"  CSV Report     : {csv_file}")
    print("=" * 52 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()