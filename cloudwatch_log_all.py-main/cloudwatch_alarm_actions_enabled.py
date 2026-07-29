#!/usr/bin/env python3
"""
Control      : CloudWatch Metric Alarm Has Actions Enabled
Description  : For every CloudWatch metric alarm in every enabled region,
                confirms ActionsEnabled=True so that ALARM/OK/INSUFFICIENT_DATA
                state changes actually trigger configured actions (SNS, Auto
                Scaling, EC2, etc.) instead of silently doing nothing.

Usage        : python3 cloudwatch_alarm_actions_enabled_check.py [-R ROLE_ARN]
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
CONTROL_NAME = "CloudWatch Metric Alarm Has Actions Enabled"

BOTO_RETRY_CONFIG = Config(retries={"max_attempts": 6, "mode": "adaptive"})

ERROR_CODE_MESSAGES = {
    "AccessDenied": "Access denied - caller lacks cloudwatch:DescribeAlarms permission",
    "AccessDeniedException": "Access denied - caller lacks cloudwatch:DescribeAlarms permission",
    "UnauthorizedOperation": "Caller is not authorized to perform this operation",
    "ThrottlingException": "Request throttled by CloudWatch after retries",
    "OptInRequired": "Region requires opt-in and is not enabled for this account",
    "InvalidClientTokenId": "Invalid/expired credentials for this region",
    "ExpiredTokenException": "Session token expired during scan",
    "AuthFailure": "AWS was not able to validate the provided access credentials",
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
def evaluate_alarm(alarm):
    """
    Decide whether one metric alarm satisfies the control.
    Returns (is_compliant: bool, evidence: str)
    """
    actions_enabled = alarm.get("ActionsEnabled", False)
    alarm_actions = alarm.get("AlarmActions", [])
    ok_actions = alarm.get("OKActions", [])
    insufficient_actions = alarm.get("InsufficientDataActions", [])
    total_actions = len(alarm_actions) + len(ok_actions) + len(insufficient_actions)

    if not actions_enabled:
        return False, "ActionsEnabled=False - state changes will not trigger any configured action"

    evidence = (
        f"ActionsEnabled=True ({total_actions} action(s) configured: "
        f"{len(alarm_actions)} AlarmActions, {len(ok_actions)} OKActions, "
        f"{len(insufficient_actions)} InsufficientDataActions)"
    )
    if total_actions == 0:
        evidence += " - NOTE: actions enabled but no action ARNs configured, alarm will not notify anyone"

    return True, evidence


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
            cw = session.client("cloudwatch", region_name=region, config=BOTO_RETRY_CONFIG)
            paginator = cw.get_paginator("describe_alarms")
            pages = paginator.paginate(AlarmTypes=["MetricAlarm"])

            alarms = []
            for page in pages:
                alarms.extend(page.get("MetricAlarms", []))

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

        for alarm in alarms:
            alarm_name = alarm.get("AlarmName", "N/A")
            alarm_arn = alarm.get("AlarmArn", "N/A")

            total_checked += 1

            try:
                is_compliant, evidence = evaluate_alarm(alarm)
            except Exception as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": alarm_name,
                    "ResourceArn": alarm_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not evaluate this alarm: {e}",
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
                "ResourceId": alarm_name,
                "ResourceArn": alarm_arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"cloudwatch_alarm_actions_enabled_{account_id}_{timestamp}.csv"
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