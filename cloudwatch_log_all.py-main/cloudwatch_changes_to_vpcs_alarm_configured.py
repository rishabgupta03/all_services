#!/usr/bin/env python3
"""
Control : AWS account has a CloudWatch Logs metric filter and alarm for VPC changes
Standard: CIS AWS Foundations 3.14
"""

import argparse
import csv
import re
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "AWS account has a CloudWatch Logs metric filter and alarm for VPC changes"
CSV_FILENAME_PREFIX = "cw_vpc_changes"

# CIS 3.14 – all required VPC-related event names
REQUIRED_PATTERN_PARTS = [
    r"\$\.eventName\s*=\s*CreateVpc",
    r"\$\.eventName\s*=\s*DeleteVpc",
    r"\$\.eventName\s*=\s*ModifyVpcAttribute",
    r"\$\.eventName\s*=\s*AcceptVpcPeeringConnection",
    r"\$\.eventName\s*=\s*CreateVpcPeeringConnection",
    r"\$\.eventName\s*=\s*DeleteVpcPeeringConnection",
    r"\$\.eventName\s*=\s*RejectVpcPeeringConnection",
    r"\$\.eventName\s*=\s*AttachClassicLinkVpc",
    r"\$\.eventName\s*=\s*DetachClassicLinkVpc",
    r"\$\.eventName\s*=\s*DisableVpcClassicLink",
    r"\$\.eventName\s*=\s*EnableVpcClassicLink",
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
    """Return True if the metric filter pattern covers all required VPC event names."""
    return all(re.search(p, filter_pattern) for p in REQUIRED_PATTERN_PARTS)


def _paginate(client, method, result_key, **kwargs):
    """Generic paginator helper – yields items from result_key across all pages."""
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


def log_group_name_from_arn(arn):
    """Extract log group name from its ARN."""
    if arn and ":log-group:" in arn:
        return arn.split(":log-group:")[1].split(":")[0]
    return None


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_region(session, region, account_id):
    results = []

    def row(resource_id, arn, status, evidence):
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
        ct     = session.client("cloudtrail", region_name=region)
        trails = list(_paginate(ct, "list_trails", "Trails"))
    except ClientError as e:
        return [row("N/A", "N/A", "SKIPPED",
                    f"Cannot list CloudTrail trails: {err_code(e)}")]

    if not trails:
        return [row("N/A", "N/A", "NON_COMPLIANT",
                    "No CloudTrail trails found in region")]

    # ── evaluate each trail ─────────────────────────────────────────────────
    for trail_ref in tqdm(trails, desc=f"  {region} trails", leave=False):
        trail_arn  = trail_ref.get("TrailARN", "N/A")
        trail_name = trail_ref.get("Name", trail_arn)

        # Get trail detail
        try:
            detail        = ct.get_trail(Name=trail_arn)["Trail"]
            log_group_arn = detail.get("CloudWatchLogsLogGroupArn")
            home_region   = detail.get("HomeRegion", region)
        except ClientError as e:
            results.append(row(trail_name, trail_arn, "SKIPPED",
                               f"get_trail failed: {err_code(e)}"))
            continue

        if not log_group_arn:
            results.append(row(trail_name, trail_arn, "NON_COMPLIANT",
                               "Trail has no CloudWatch Logs log group configured"))
            continue

        log_group = log_group_name_from_arn(log_group_arn)
        if not log_group:
            results.append(row(trail_name, trail_arn, "SKIPPED",
                               f"Cannot parse log group name from ARN: {log_group_arn}"))
            continue

        # ── look for a matching metric filter ───────────────────────────────
        try:
            logs    = session.client("logs", region_name=home_region)
            filters = list(_paginate(
                logs, "describe_metric_filters", "metricFilters",
                logGroupName=log_group,
            ))
        except ClientError as e:
            code = err_code(e)
            reason = (
                f"Access denied listing metric filters: {code}"
                if code in ("AccessDeniedException", "UnauthorizedClient")
                else f"describe_metric_filters error: {code}"
            )
            results.append(row(trail_name, trail_arn, "SKIPPED", reason))
            continue

        matching_filter = next(
            (f for f in filters if pattern_matches(f.get("filterPattern", ""))),
            None,
        )

        if not matching_filter:
            results.append(row(trail_name, trail_arn, "NON_COMPLIANT",
                               f"No metric filter covering all required VPC change "
                               f"events found on log group '{log_group}'"))
            continue

        metric_name = (
            matching_filter.get("metricTransformations", [{}])[0].get("metricName", "")
        )
        metric_ns = (
            matching_filter.get("metricTransformations", [{}])[0].get("metricNamespace", "")
        )

        # ── verify at least one alarm targets this metric ───────────────────
        try:
            cw     = session.client("cloudwatch", region_name=home_region)
            alarms = cw.describe_alarms_for_metric(
                MetricName=metric_name, Namespace=metric_ns
            ).get("MetricAlarms", [])
        except ClientError as e:
            results.append(row(trail_name, trail_arn, "SKIPPED",
                               f"describe_alarms_for_metric error: {err_code(e)}"))
            continue

        if not alarms:
            results.append(row(trail_name, trail_arn, "NON_COMPLIANT",
                               f"Metric filter '{matching_filter['filterName']}' exists "
                               f"but no CloudWatch alarm is configured for metric "
                               f"'{metric_ns}/{metric_name}'"))
            continue

        alarm_names = ", ".join(a["AlarmName"] for a in alarms)
        results.append(row(trail_name, trail_arn, "COMPLIANT",
                           f"Metric filter '{matching_filter['filterName']}' and "
                           f"alarm(s) [{alarm_names}] are in place for VPC change events"))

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
        for r in check_region(session, region, account_id):
            all_results.append(r)
            if r["Status"] == "COMPLIANT":
                compliant     += 1; total_checked += 1
            elif r["Status"] == "NON_COMPLIANT":
                non_compliant += 1; total_checked += 1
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
    parser = argparse.ArgumentParser(description=f"AWS Compliance – {CONTROL_NAME}")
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