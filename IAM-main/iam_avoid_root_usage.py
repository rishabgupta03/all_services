#!/usr/bin/env python3
"""
Control:  iam_avoid_root_usage
Title:    AWS account root user has not been used in the last day
"""

import argparse
import csv
import time
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_avoid_root_usage"
CONTROL_TITLE = "AWS account root user has not been used in the last day"

# Credential report field names we care about for root activity.
ACTIVITY_FIELDS = [
    "password_last_used",
    "access_key_1_last_used_date",
    "access_key_2_last_used_date",
]

# Values the credential report uses to mean "never used" / "not applicable".
NO_ACTIVITY_VALUES = {"", "n/a", "not_supported", "no_information"}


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
# IAM is a global service - there is exactly one root account per
# account, so there is nothing to enumerate with get_regions().
# A single "global" pseudo-region keeps the CSV shape identical to
# the regional scripts.

GLOBAL_REGION = "global"


# ==================================================
# HELPERS
# ==================================================

def classify_error(error):
    """Turn a ClientError into a short, human-readable evidence string."""
    code = error.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
        return f"Access denied ({code})"
    return f"API error ({code})"


def fetch_credential_report(iam, max_wait_seconds=20):
    """Generate (if needed) and return the credential report as text."""
    deadline = time.time() + max_wait_seconds
    while time.time() < deadline:
        state = iam.generate_credential_report().get("State")
        if state == "COMPLETE":
            break
        time.sleep(2)
    report = iam.get_credential_report()
    return report["Content"].decode("utf-8")


def parse_timestamp(value):
    if not value or value.strip().lower() in NO_ACTIVITY_VALUES:
        return None
    try:
        return datetime.fromisoformat(value.strip())
    except ValueError:
        return None


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam", region_name="us-east-1")  # IAM API endpoint is global

    results = []
    total_checked = 1  # single resource: the root account
    compliant = 0
    non_compliant = 0
    skipped = 0

    resource_id = "root-account"
    resource_arn = f"arn:aws:iam::{account_id}:root"

    with tqdm(total=1, desc="Checking root account last usage") as pbar:
        try:
            report_text = fetch_credential_report(iam)
            reader = csv.DictReader(report_text.splitlines())
            root_row = next((row for row in reader if row.get("user") == "<root_account>"), None)

            if root_row is None:
                status = "SKIPPED"
                evidence = "Root account row not found in credential report"
                skipped += 1
            else:
                threshold = datetime.now(timezone.utc) - timedelta(days=1)
                recent_activity = []

                for field in ACTIVITY_FIELDS:
                    ts = parse_timestamp(root_row.get(field, ""))
                    if ts and ts >= threshold:
                        recent_activity.append(field)

                if recent_activity:
                    status = "NON_COMPLIANT"
                    evidence = f"Root account was used in the last 24h ({', '.join(recent_activity)})"
                    non_compliant += 1
                else:
                    status = "COMPLIANT"
                    evidence = "Root account has not been used in the last 24 hours"
                    compliant += 1

        except ClientError as e:
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": resource_id,
            "ResourceArn": resource_arn,
            "Status": status,
            "Evidence": evidence,
        })
        pbar.update(1)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_ID}")
    print(f"TITLE:   {CONTROL_TITLE}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    filename = write_csv(results, account_id)

    print("\n" + "-" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Report    : {filename}")
    print("-" * 60)


if __name__ == "__main__":
    main()
