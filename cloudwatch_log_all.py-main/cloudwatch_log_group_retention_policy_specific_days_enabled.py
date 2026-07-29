#!/usr/bin/env python3
"""
Control : CloudWatch log group has a retention policy of at least the configured
          minimum days or never expires
Standard: CIS AWS Foundations / Custom
"""

import argparse
import csv
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = (
    "CloudWatch log group has a retention policy of at least the "
    "configured minimum days or never expires"
)
CSV_FILENAME_PREFIX = "cw_log_group_retention"

# Default minimum retention in days – override via --min-days at runtime
DEFAULT_MIN_DAYS = 365

# Valid AWS retention values (days); 0 is used internally to mean "Never Expire"
VALID_RETENTION_VALUES = {
    1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365,
    400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653,
}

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


def evaluate_retention(retention_in_days, min_days):
    """
    Return (status, evidence) for a single log group's retention setting.

    Rules:
      - retentionInDays absent / None  → Never Expires → COMPLIANT
      - retentionInDays >= min_days    → COMPLIANT
      - retentionInDays < min_days     → NON_COMPLIANT
    """
    # Never Expires: AWS omits the field entirely when no retention is set
    if retention_in_days is None:
        return "COMPLIANT", (
            "Retention policy is set to 'Never Expire'; "
            "satisfies the minimum retention requirement"
        )

    if retention_in_days >= min_days:
        return "COMPLIANT", (
            f"Retention is {retention_in_days} day(s), which meets or exceeds "
            f"the required minimum of {min_days} day(s)"
        )

    return "NON_COMPLIANT", (
        f"Retention is {retention_in_days} day(s), which is below "
        f"the required minimum of {min_days} day(s)"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_region(session, region, account_id, min_days):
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

    # ── list all CloudWatch log groups ──────────────────────────────────────
    try:
        logs      = session.client("logs", region_name=region)
        paginator = logs.get_paginator("describe_log_groups")
        log_groups = [
            lg
            for page in paginator.paginate()
            for lg in page.get("logGroups", [])
        ]
    except ClientError as e:
        code = err_code(e)
        reason = (
            f"Access denied listing log groups: {code}"
            if code in ("AccessDeniedException", "UnauthorizedClient")
            else f"describe_log_groups error: {code}"
        )
        return [row("N/A", "N/A", "SKIPPED", reason)]

    if not log_groups:
        return [row("N/A", "N/A", "SKIPPED",
                    "No CloudWatch log groups found in region")]

    # ── evaluate each log group ─────────────────────────────────────────────
    for lg in tqdm(log_groups, desc=f"  {region} log groups", leave=False):
        lg_name = lg.get("logGroupName", "N/A")
        lg_arn  = (
            lg.get("arn", f"arn:aws:logs:{region}:{account_id}:log-group:{lg_name}")
            .rstrip(":*")
        )

        # retentionInDays is absent when "Never Expire" is set
        retention = lg.get("retentionInDays")
        status, evidence = evaluate_retention(retention, min_days)
        results.append(row(lg_name, lg_arn, status, evidence))

    return results


def check_control(session, min_days):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    all_results   = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\n  Regions to scan      : {len(regions)}")
    print(f"  Minimum retention    : {min_days} day(s)\n")

    for region in tqdm(regions, desc="Scanning regions"):
        for r in check_region(session, region, account_id, min_days):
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
    parser.add_argument("-R", "--role-arn",  help="IAM role ARN to assume")
    parser.add_argument(
        "--min-days",
        type=int,
        default=DEFAULT_MIN_DAYS,
        help=(
            f"Minimum acceptable retention in days "
            f"(default: {DEFAULT_MIN_DAYS}). "
            f"Must be one of: {sorted(VALID_RETENTION_VALUES)}"
        ),
    )
    args = parser.parse_args()

    if args.min_days not in VALID_RETENTION_VALUES:
        parser.error(
            f"--min-days {args.min_days} is not a valid AWS retention value. "
            f"Choose from: {sorted(VALID_RETENTION_VALUES)}"
        )

    session = get_session(args.role_arn)
    results, total_checked, compliant, non_compliant, skipped, account_id = (
        check_control(session, args.min_days)
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print(f"""
====================================================
  CONTROL  : {CONTROL_NAME}
  ACCOUNT  : {account_id}
  MIN DAYS : {args.min_days}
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