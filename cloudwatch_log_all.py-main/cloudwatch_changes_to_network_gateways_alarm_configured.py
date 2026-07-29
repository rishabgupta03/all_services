#!/usr/bin/env python3
"""
Control : CloudWatch metric filter and alarm exist for network gateway changes
Standard: CIS AWS Foundations / Custom
"""

import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch metric filter and alarm exist for network gateway changes"
CSV_FILENAME_PREFIX = "cw_network_gateway_changes"

# Required filter pattern (CIS 3.12 canonical form – whitespace-normalised for matching)
REQUIRED_PATTERN_PARTS = [
    r"\$\.eventName\s*=\s*CreateCustomerGateway",
    r"\$\.eventName\s*=\s*DeleteCustomerGateway",
    r"\$\.eventName\s*=\s*AttachInternetGateway",
    r"\$\.eventName\s*=\s*CreateInternetGateway",
    r"\$\.eventName\s*=\s*DeleteInternetGateway",
    r"\$\.eventName\s*=\s*DetachInternetGateway",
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
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def err_code(exc):
    """Extract error code string from a ClientError."""
    return exc.response["Error"]["Code"]


def pattern_matches(filter_pattern):
    """Return True if the metric filter pattern covers all required event names."""
    return all(re.search(p, filter_pattern) for p in REQUIRED_PATTERN_PARTS)


def _paginate(client, method, result_key, **kwargs):
    """Generic paginator helper – yields items from result_key across all pages."""
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


def get_trail_log_group(trails_client, trail_arn):
    """Return (log_group_name, home_region) for a trail, or (None, None) on error."""
    try:
        detail = trails_client.get_trail(Name=trail_arn)["Trail"]
        return detail.get("CloudWatchLogsLogGroupArn"), detail.get("HomeRegion")
    except ClientError:
        return None, None


def log_group_name_from_arn(arn):
    """Extract log group name from its ARN."""
    # arn:aws:logs:region:account:log-group:/name:*
    if arn and ":log-group:" in arn:
        part = arn.split(":log-group:")[1]
        return part.split(":")[0]
    return None


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_region(session, region, account_id):
    """
    Evaluate the control for a single region.

    Returns list of result dicts. CloudTrail / CloudWatch is global-ish
    (trails can be multi-region) but we check each region independently
    to surface per-region posture.
    """
    results = []

    def skipped_row(resource_id, arn, reason):
        return {
            "Account": account_id,
            "Region": region,
            "ResourceId": resource_id,
            "ResourceArn": arn,
            "Status": "SKIPPED",
            "Evidence": reason,
        }

    def result_row(resource_id, arn, status, evidence):
        return {
            "Account": account_id,
            "Region": region,
            "ResourceId": resource_id,
            "ResourceArn": arn,
            "Status": status,
            "Evidence": evidence,
        }

    # ── list CloudTrail trails ──────────────────────────────────────────────
    try:
        ct = session.client("cloudtrail", region_name=region)
        trails = list(_paginate(ct, "list_trails", "Trails"))
    except ClientError as e:
        code = err_code(e)
        results.append(skipped_row("N/A", "N/A",
            f"Cannot list CloudTrail trails: {code}"))
        return results

    if not trails:
        results.append(result_row("N/A", "N/A", "NON_COMPLIANT",
            "No CloudTrail trails found in region"))
        return results

    # ── evaluate each trail ─────────────────────────────────────────────────
    for trail_ref in tqdm(trails, desc=f"  {region} trails", leave=False):
        trail_arn  = trail_ref.get("TrailARN", "N/A")
        trail_name = trail_ref.get("Name",     trail_arn)

        # Get trail detail for log group
        try:
            detail       = ct.get_trail(Name=trail_arn)["Trail"]
            log_group_arn = detail.get("CloudWatchLogsLogGroupArn")
            home_region   = detail.get("HomeRegion", region)
        except ClientError as e:
            results.append(skipped_row(trail_name, trail_arn,
                f"get_trail failed: {err_code(e)}"))
            continue

        if not log_group_arn:
            results.append(result_row(trail_name, trail_arn, "NON_COMPLIANT",
                "Trail has no CloudWatch Logs log group configured"))
            continue

        log_group = log_group_name_from_arn(log_group_arn)
        if not log_group:
            results.append(skipped_row(trail_name, trail_arn,
                f"Cannot parse log group name from ARN: {log_group_arn}"))
            continue

        # ── look for a matching metric filter in the log group ──────────────
        try:
            logs = session.client("logs", region_name=home_region)
            filters = list(_paginate(
                logs, "describe_metric_filters", "metricFilters",
                logGroupName=log_group,
            ))
        except ClientError as e:
            code = err_code(e)
            if code in ("AccessDeniedException", "UnauthorizedClient"):
                results.append(skipped_row(trail_name, trail_arn,
                    f"Access denied listing metric filters: {code}"))
            else:
                results.append(skipped_row(trail_name, trail_arn,
                    f"describe_metric_filters error: {code}"))
            continue

        matching_filter = next(
            (f for f in filters if pattern_matches(f.get("filterPattern", ""))),
            None,
        )

        if not matching_filter:
            results.append(result_row(trail_name, trail_arn, "NON_COMPLIANT",
                f"No metric filter covering all required network-gateway events "
                f"found on log group '{log_group}'"))
            continue

        metric_name = (
            matching_filter.get("metricTransformations", [{}])[0]
            .get("metricName", "")
        )
        metric_ns = (
            matching_filter.get("metricTransformations", [{}])[0]
            .get("metricNamespace", "")
        )

        # ── check that at least one alarm targets this metric ───────────────
        try:
            cw = session.client("cloudwatch", region_name=home_region)
            alarms_resp = cw.describe_alarms_for_metric(
                MetricName=metric_name,
                Namespace=metric_ns,
            )
            alarms = alarms_resp.get("MetricAlarms", [])
        except ClientError as e:
            code = err_code(e)
            results.append(skipped_row(trail_name, trail_arn,
                f"describe_alarms_for_metric error: {code}"))
            continue

        if not alarms:
            results.append(result_row(trail_name, trail_arn, "NON_COMPLIANT",
                f"Metric filter '{matching_filter['filterName']}' exists but no "
                f"CloudWatch alarm is configured for metric "
                f"'{metric_ns}/{metric_name}'"))
            continue

        alarm_names = ", ".join(a["AlarmName"] for a in alarms)
        results.append(result_row(trail_name, trail_arn, "COMPLIANT",
            f"Metric filter '{matching_filter['filterName']}' and alarm(s) "
            f"[{alarm_names}] are in place for network gateway change events"))

    return results


def check_control(session):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    all_results   = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\n  Regions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        region_results = check_region(session, region, account_id)
        all_results.extend(region_results)
        for r in region_results:
            if r["Status"] == "COMPLIANT":
                compliant += 1
                total_checked += 1
            elif r["Status"] == "NON_COMPLIANT":
                non_compliant += 1
                total_checked += 1
            else:
                skipped += 1

    return all_results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"{CSV_FILENAME_PREFIX}_{account_id}_{ts}.csv"
    fields   = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description=f"AWS Compliance – {CONTROL_NAME}"
    )
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    results, total_checked, compliant, non_compliant, skipped, account_id = (
        check_control(session)
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print(f"""
====================================================
  CONTROL  : {CONTROL_NAME}
  ACCOUNT  : {account_id}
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