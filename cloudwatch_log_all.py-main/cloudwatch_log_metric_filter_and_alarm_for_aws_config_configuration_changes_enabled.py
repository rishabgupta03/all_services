#!/usr/bin/env python3
"""
Control: CloudWatch Logs Metric Filter and Alarm Exist for AWS Config Configuration Changes
Checks that a CloudWatch Logs metric filter and corresponding alarm are configured
to monitor AWS Config configuration changes across all enabled AWS regions.

Required metric filter pattern (matches CIS AWS Foundations Benchmark):
    { ($.eventSource = config.amazonaws.com) &&
      (($.eventName = StopConfigurationRecorder) ||
       ($.eventName = DeleteDeliveryChannel) ||
       ($.eventName = PutDeliveryChannel) ||
       ($.eventName = PutConfigurationRecorder)) }
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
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

# Keywords that must all be present in the metric filter pattern
# to consider it matching AWS Config configuration changes.
# This is intentionally keyword-based (not exact-string match) to
# accommodate minor formatting differences across accounts.
REQUIRED_KEYWORDS = [
    "config.amazonaws.com",
    "StopConfigurationRecorder",
    "DeleteDeliveryChannel",
    "PutDeliveryChannel",
    "PutConfigurationRecorder",
]


def _err_code(e):
    """Extract error code from a ClientError."""
    return e.response["Error"]["Code"]


def _is_access_denied(e):
    return _err_code(e) in (
        "AccessDeniedException", "AccessDenied",
        "UnauthorizedAccess", "AuthorizationError",
    )


def _paginate_all(client, method, result_key, **kwargs):
    """Generic paginator — yields all items across pages."""
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])


def pattern_matches_config_changes(pattern):
    """
    Return True if the metric filter pattern contains all required
    AWS Config event keywords (case-insensitive).
    """
    pattern_lower = pattern.lower()
    return all(kw.lower() in pattern_lower for kw in REQUIRED_KEYWORDS)


def get_alarms_for_metric(cw_client, metric_name, metric_namespace):
    """
    Return list of alarm names that reference the given custom metric.
    Returns empty list on any error (alarm check is best-effort within
    the broader region evaluation).
    """
    try:
        resp = cw_client.describe_alarms_for_metric(
            MetricName=metric_name,
            Namespace=metric_namespace,
        )
        return [a["AlarmName"] for a in resp.get("MetricAlarms", [])]
    except ClientError:
        return []


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):

        # Resource identifier for region-level rows (no specific log group yet)
        region_arn = f"arn:aws:logs:{region}:{account_id}:*"

        try:
            logs = session.client("logs",           region_name=region)
            cw   = session.client("cloudwatch",     region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account":          account_id,
                "Region":           region,
                "LogGroupName":     "N/A",
                "MetricFilterName": "N/A",
                "AlarmName":        "N/A",
                "ResourceArn":      region_arn,
                "Status":           "SKIPPED",
                "Evidence":         f"Could not create clients: {_err_code(e)}",
            })
            continue

        # ── Fetch all log groups in region ────────────────────────────
        try:
            log_groups = list(_paginate_all(logs, "describe_log_groups", "logGroups"))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account":          account_id,
                "Region":           region,
                "LogGroupName":     "N/A",
                "MetricFilterName": "N/A",
                "AlarmName":        "N/A",
                "ResourceArn":      region_arn,
                "Status":           "SKIPPED",
                "Evidence":         (
                    f"Access denied listing log groups: {_err_code(e)}"
                    if _is_access_denied(e)
                    else f"Error listing log groups: {_err_code(e)}"
                ),
            })
            continue

        if not log_groups:
            # No log groups at all → control cannot be satisfied
            total_checked += 1
            non_compliant += 1
            results.append({
                "Account":          account_id,
                "Region":           region,
                "LogGroupName":     "N/A",
                "MetricFilterName": "N/A",
                "AlarmName":        "N/A",
                "ResourceArn":      region_arn,
                "Status":           "NON_COMPLIANT",
                "Evidence":         "No CloudWatch log groups exist in region; metric filter and alarm cannot be present.",
            })
            continue

        # ── Search every log group for a matching metric filter ────────
        matching_filter   = None
        matching_group    = None
        matching_alarms   = []
        filter_found      = False
        alarm_found       = False
        filter_skip_evidence = None

        for lg in tqdm(log_groups, desc=f"  {region}", leave=False):
            group_name = lg["logGroupName"]

            try:
                filters = list(_paginate_all(
                    logs, "describe_metric_filters", "metricFilters",
                    logGroupName=group_name,
                ))
            except ClientError as e:
                # One inaccessible log group should not fail the whole region;
                # record and continue scanning remaining groups.
                filter_skip_evidence = (
                    f"Access denied reading metric filters on log group "
                    f"'{group_name}': {_err_code(e)}"
                    if _is_access_denied(e)
                    else f"Error reading metric filters on log group "
                         f"'{group_name}': {_err_code(e)}"
                )
                continue

            for f in filters:
                if pattern_matches_config_changes(f.get("filterPattern", "")):
                    filter_found    = True
                    matching_filter = f["filterName"]
                    matching_group  = group_name

                    # Check whether any alarm references this filter's metric
                    for transform in f.get("metricTransformations", []):
                        metric_name      = transform.get("metricName", "")
                        metric_namespace = transform.get("metricNamespace", "")
                        alarms = get_alarms_for_metric(cw, metric_name, metric_namespace)
                        matching_alarms.extend(alarms)

                    break  # one matching filter per region is sufficient

            if filter_found:
                break

        alarm_found = bool(matching_alarms)
        group_arn   = (
            f"arn:aws:logs:{region}:{account_id}:log-group:{matching_group}"
            if matching_group else region_arn
        )

        total_checked += 1

        if filter_found and alarm_found:
            compliant += 1
            status   = "COMPLIANT"
            evidence = (
                f"Metric filter '{matching_filter}' on log group '{matching_group}' "
                f"matches AWS Config configuration changes. "
                f"Alarm(s) configured: {', '.join(matching_alarms)}."
            )
        elif filter_found and not alarm_found:
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"Metric filter '{matching_filter}' on log group '{matching_group}' "
                f"matches AWS Config configuration changes, but NO alarm is associated "
                f"with its metric. Alarm must be created to complete the control."
            )
        elif filter_skip_evidence:
            # Filter check was partially blocked — cannot make a determination
            skipped += 1
            status   = "SKIPPED"
            evidence = filter_skip_evidence
        else:
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                "No metric filter found in any log group whose pattern covers all "
                "required AWS Config events: StopConfigurationRecorder, "
                "DeleteDeliveryChannel, PutDeliveryChannel, PutConfigurationRecorder."
            )

        results.append({
            "Account":          account_id,
            "Region":           region,
            "LogGroupName":     matching_group  or "N/A",
            "MetricFilterName": matching_filter or "N/A",
            "AlarmName":        ", ".join(matching_alarms) if matching_alarms else "N/A",
            "ResourceArn":      group_arn,
            "Status":           status,
            "Evidence":         evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename   = f"cloudwatch_config_changes_alarm_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "LogGroupName", "MetricFilterName",
        "AlarmName", "ResourceArn", "Status", "Evidence",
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
        description=(
            "Control: CloudWatch Logs Metric Filter and Alarm Exist "
            "for AWS Config Configuration Changes"
        )
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print("CONTROL : CW Metric Filter + Alarm for AWS Config Changes")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control       : CW Metric Filter + Alarm for AWS Config Changes")
    print(f"  Account       : {account_id}")
    print(f"  Total Checked : {total_checked}")
    print(f"  Compliant     : {compliant}")
    print(f"  Non-Compliant : {non_compliant}")
    print(f"  Skipped       : {skipped}")
    print(f"  Overall       : {overall}")
    print(f"  CSV Report    : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()