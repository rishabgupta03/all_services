#!/usr/bin/env python3
"""
Control: CloudWatch Log Group Contains No Secrets in Log Events
Checks that CloudWatch log groups do not contain secrets (access keys, passwords,
tokens, private keys) in recent log events across all enabled AWS regions.
"""

import boto3
import argparse
import csv
import os
import re
from datetime import datetime, timedelta, timezone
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

# Secret patterns to search for in log events
SECRET_PATTERNS = {
    "AWS Access Key":     re.compile(r"(?<![A-Z0-9])[A-Z0-9]{20}(?![A-Z0-9])"),
    "AWS Secret Key":     re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
    "Generic Password":   re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+"),
    "Bearer Token":       re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
    "Private Key Header": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "Generic Secret":     re.compile(r"(?i)(secret|token|api[_\-]?key)\s*[:=]\s*\S+"),
}

# How many hours back to sample log events
LOOKBACK_HOURS = 24
# Max log events to sample per log stream (avoid runaway costs)
MAX_EVENTS_PER_STREAM = 50
# Max streams to sample per log group
MAX_STREAMS_PER_GROUP = 5


def _err_code(e):
    """Extract error code from a ClientError."""
    return e.response["Error"]["Code"]


def _is_access_denied(e):
    return _err_code(e) in ("AccessDeniedException", "AccessDenied", "UnauthorizedAccess")


def scan_log_group(logs_client, log_group_name, account_id, region):
    """
    Sample recent log events from a log group and scan for secrets.
    Returns (status, evidence, matched_pattern_or_none).
    """
    start_ms = int(
        (datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)).timestamp() * 1000
    )

    # Fetch most recent streams
    try:
        streams_resp = logs_client.describe_log_streams(
            logGroupName=log_group_name,
            orderBy="LastEventTime",
            descending=True,
            limit=MAX_STREAMS_PER_GROUP,
        )
        streams = streams_resp.get("logStreams", [])
    except ClientError as e:
        if _is_access_denied(e):
            return "SKIPPED", f"Access denied listing streams: {_err_code(e)}", None
        return "SKIPPED", f"Error listing streams: {_err_code(e)}", None

    if not streams:
        return "COMPLIANT", "No log streams found in log group", None

    for stream in streams:
        stream_name = stream["logStreamName"]
        try:
            events_resp = logs_client.get_log_events(
                logGroupName=log_group_name,
                logStreamName=stream_name,
                startTime=start_ms,
                limit=MAX_EVENTS_PER_STREAM,
                startFromHead=False,
            )
        except ClientError as e:
            if _is_access_denied(e):
                return "SKIPPED", f"Access denied reading stream '{stream_name}': {_err_code(e)}", None
            # Non-fatal: skip this stream, try next
            continue

        for event in events_resp.get("events", []):
            message = event.get("message", "")
            for pattern_name, pattern in SECRET_PATTERNS.items():
                if pattern.search(message):
                    snippet = message[:120].replace("\n", " ")
                    return (
                        "NON_COMPLIANT",
                        f"Potential secret found ({pattern_name}) in stream '{stream_name}': {snippet!r}",
                        pattern_name,
                    )

    return "COMPLIANT", f"No secrets detected in last {LOOKBACK_HOURS}h of sampled log events", None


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
        try:
            logs = session.client("logs", region_name=region)
            paginator = logs.get_paginator("describe_log_groups")
        except ClientError as e:
            skipped += 1
            results.append({
                "Account":      account_id,
                "Region":       region,
                "ResourceId":   "N/A",
                "ResourceArn":  "N/A",
                "Status":       "SKIPPED",
                "Evidence":     f"Could not create CloudWatch Logs client: {_err_code(e)}",
            })
            continue

        try:
            pages = list(paginator.paginate())
        except ClientError as e:
            skipped += 1
            results.append({
                "Account":      account_id,
                "Region":       region,
                "ResourceId":   "N/A",
                "ResourceArn":  "N/A",
                "Status":       "SKIPPED",
                "Evidence":     f"Access denied listing log groups: {_err_code(e)}",
            })
            continue

        log_groups = [lg for page in pages for lg in page.get("logGroups", [])]

        for lg in tqdm(log_groups, desc=f"  {region}", leave=False):
            total_checked += 1
            group_name = lg["logGroupName"]
            group_arn  = lg.get("arn", f"arn:aws:logs:{region}:{account_id}:log-group:{group_name}")
            # ARN from API includes trailing :* — normalise it
            group_arn  = group_arn.rstrip(":*")

            status, evidence, _ = scan_log_group(logs, group_name, account_id, region)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  group_name,
                "ResourceArn": group_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"cloudwatch_no_secrets_{account_id}.csv"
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
    parser = argparse.ArgumentParser(
        description="Control: CloudWatch Log Group Contains No Secrets in Log Events"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print("CONTROL : CloudWatch Log Group Contains No Secrets")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control       : CloudWatch Log Group Contains No Secrets")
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