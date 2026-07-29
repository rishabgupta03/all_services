#!/usr/bin/env python3
"""
Control      : Account Monitors VPC Route Table Changes With a CloudWatch
               Logs Metric Filter and Alarm
Description  : For every CloudTrail trail (evaluated once, in its true home
                region, via includeShadowTrails=False), confirms the full
                monitoring chain exists:
                  1) trail is actively logging (IsLogging=True)
                  2) trail delivers to a CloudWatch Logs log group
                  3) that log group has a metric filter whose pattern covers
                     ALL of CreateRoute, CreateRouteTable, ReplaceRoute,
                     ReplaceRouteTableAssociation, DeleteRouteTable,
                     DeleteRoute, DisassociateRouteTable
                  4) a CloudWatch alarm exists on that filter's metric
                  5) that alarm has ActionsEnabled=True and at least one
                     AlarmAction configured

Usage        : python3 vpc_route_table_change_monitoring_check.py [-R ROLE_ARN]

NOTE: alarm matching is done on the alarm's top-level MetricName/Namespace
fields (the classic single-metric alarm shape used by virtually all CIS-style
metric-filter alarms). Newer multi-metric "Metrics" expression alarms are not
matched - flag any of those for manual review if this control comes back
NON_COMPLIANT but you can see an alarm exists.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from tqdm import tqdm

# ==================================================
# CONFIG
# ==================================================
CONTROL_NAME = "Account Monitors VPC Route Table Changes With a CloudWatch Logs Metric Filter and Alarm"

REQUIRED_ROUTE_TABLE_EVENTS = {
    "CreateRoute",
    "CreateRouteTable",
    "ReplaceRoute",
    "ReplaceRouteTableAssociation",
    "DeleteRouteTable",
    "DeleteRoute",
    "DisassociateRouteTable",
}

BOTO_RETRY_CONFIG = Config(retries={"max_attempts": 6, "mode": "adaptive"})

ERROR_CODE_MESSAGES = {
    "AccessDenied": "Access denied - caller lacks cloudtrail/logs/cloudwatch Describe* permission",
    "AccessDeniedException": "Access denied - caller lacks cloudtrail/logs/cloudwatch Describe* permission",
    "UnauthorizedOperation": "Caller is not authorized to perform this operation",
    "ThrottlingException": "Request throttled after retries",
    "OptInRequired": "Region requires opt-in and is not enabled for this account",
    "InvalidClientTokenId": "Invalid/expired credentials for this region",
    "ExpiredTokenException": "Session token expired during scan",
    "AuthFailure": "AWS was not able to validate the provided access credentials",
    "ResourceNotFoundException": "Referenced log group no longer exists",
}


def describe_client_error(e: ClientError) -> str:
    """Return one short, human-readable line for a ClientError (no raw tracebacks)."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    message = e.response.get("Error", {}).get("Message", str(e))
    return f"{ERROR_CODE_MESSAGES.get(code, code)} ({message})"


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
    ec2 = session.client("ec2", region_name="us-east-1", config=BOTO_RETRY_CONFIG)
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def extract_log_group_name(log_group_arn):
    """arn:aws:logs:region:account-id:log-group:NAME[:*]  ->  NAME"""
    parts = log_group_arn.split(":log-group:")
    if len(parts) != 2:
        return None
    return parts[1].rstrip(":*")


def metric_filter_covers_route_table_changes(filter_pattern):
    return all(event in filter_pattern for event in REQUIRED_ROUTE_TABLE_EVENTS)


def find_qualifying_alarm(cw_client, metric_name, metric_namespace):
    paginator = cw_client.get_paginator("describe_alarms")
    for page in paginator.paginate(AlarmTypes=["MetricAlarm"]):
        for alarm in page.get("MetricAlarms", []):
            if alarm.get("MetricName") == metric_name and alarm.get("Namespace") == metric_namespace:
                return alarm
    return None


def evaluate_trail_monitoring(session, region, is_logging, log_group_arn):
    """
    Walk trail -> log group -> metric filter -> alarm -> actions.
    Returns (is_compliant: bool, evidence: str)
    """
    if not is_logging:
        return False, "Trail logging is currently disabled (IsLogging=False)"

    if not log_group_arn:
        return False, "Trail has no CloudWatch Logs log group configured - cannot monitor via metric filter"

    log_group_name = extract_log_group_name(log_group_arn)
    if not log_group_name:
        return False, f"Could not parse log group name from ARN '{log_group_arn}'"

    logs_client = session.client("logs", region_name=region, config=BOTO_RETRY_CONFIG)
    mf_paginator = logs_client.get_paginator("describe_metric_filters")

    qualifying_filter = None
    for page in mf_paginator.paginate(logGroupName=log_group_name):
        for mf in page.get("metricFilters", []):
            if metric_filter_covers_route_table_changes(mf.get("filterPattern", "")):
                qualifying_filter = mf
                break
        if qualifying_filter:
            break

    if not qualifying_filter:
        return False, (
            f"No metric filter on log group '{log_group_name}' matches all required route table "
            f"change events ({', '.join(sorted(REQUIRED_ROUTE_TABLE_EVENTS))})"
        )

    transformations = qualifying_filter.get("metricTransformations", [])
    if not transformations:
        return False, f"Metric filter '{qualifying_filter.get('filterName')}' has no metric transformation configured"

    metric_name = transformations[0].get("metricName")
    metric_namespace = transformations[0].get("metricNamespace")

    cw_client = session.client("cloudwatch", region_name=region, config=BOTO_RETRY_CONFIG)
    alarm = find_qualifying_alarm(cw_client, metric_name, metric_namespace)

    if not alarm:
        return False, (
            f"Metric filter '{qualifying_filter.get('filterName')}' exists (metric "
            f"{metric_namespace}/{metric_name}) but no CloudWatch alarm is configured on it"
        )

    alarm_actions = alarm.get("AlarmActions", [])
    actions_enabled = alarm.get("ActionsEnabled", False)

    if not alarm_actions or not actions_enabled:
        return False, (
            f"Alarm '{alarm.get('AlarmName')}' exists on metric {metric_namespace}/{metric_name} but is "
            f"not actionable (ActionsEnabled={actions_enabled}, {len(alarm_actions)} AlarmAction(s) configured)"
        )

    return True, (
        f"Log group '{log_group_name}' has metric filter '{qualifying_filter.get('filterName')}' "
        f"({metric_namespace}/{metric_name}) wired to alarm '{alarm.get('AlarmName')}' with "
        f"{len(alarm_actions)} action(s) enabled"
    )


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
            ct = session.client("cloudtrail", region_name=region, config=BOTO_RETRY_CONFIG)
            trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])

        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": describe_client_error(e),
            })
            continue

        for trail in trails:
            trail_name = trail.get("Name", "N/A")
            trail_arn = trail.get("TrailARN", "N/A")

            total_checked += 1

            try:
                is_logging = ct.get_trail_status(Name=trail_arn).get("IsLogging", False)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": trail_name,
                    "ResourceArn": trail_arn,
                    "Status": "SKIPPED",
                    "Evidence": describe_client_error(e),
                })
                continue

            try:
                is_compliant, evidence = evaluate_trail_monitoring(
                    session, region, is_logging, trail.get("CloudWatchLogsLogGroupArn")
                )
            except ClientError as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": trail_name,
                    "ResourceArn": trail_arn,
                    "Status": "SKIPPED",
                    "Evidence": describe_client_error(e),
                })
                continue
            except Exception as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": trail_name,
                    "ResourceArn": trail_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not evaluate monitoring chain: {e}",
                })
                continue

            if is_compliant:
                compliant += 1
                status = "COMPLIANT"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"

            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": trail_name,
                "ResourceArn": trail_arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"vpc_route_table_change_monitoring_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", default=None, help="IAM role ARN to assume")
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except ClientError as e:
        print(f"FATAL: Could not establish AWS session - {describe_client_error(e)}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_path = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL         : {CONTROL_NAME}")
    print(f"ACCOUNT         : {account_id}")
    print(f"TOTAL CHECKED   : {total_checked}")
    print(f"COMPLIANT       : {compliant}")
    print(f"NON-COMPLIANT   : {non_compliant}")
    print(f"SKIPPED         : {skipped}")
    print(f"OVERALL STATUS  : {overall}")
    print(f"CSV GENERATED   : {csv_path}")
    print("=" * 60)


if __name__ == "__main__":
    main()