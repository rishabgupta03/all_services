#!/usr/bin/env python3
"""
Check ID : iam_user_with_temporary_credentials
Control  : IAM user does not use long-lived credentials to access services
           other than IAM or STS

Logic
-----
For every IAM user:
  - List active access keys (the "long-lived credentials").
  - If the user has none -> COMPLIANT.
  - If it has active keys, inspect where each key was last used
    (iam:GetAccessKeyLastUsed).
      - If any key was last used against a service other than IAM/STS
        -> NON_COMPLIANT.
      - If keys exist but were never used, or only ever used against
        IAM/STS -> COMPLIANT.
      - If usage could not be determined -> SKIPPED.

IAM is a global service, so there is no per-region scan here.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = (
    "IAM user does not use long-lived credentials to access services "
    "other than IAM or STS"
)
CHECK_ID = "iam_user_with_temporary_credentials"
ALLOWED_SERVICES = {"iam", "sts"}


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
# HELPERS
# ==================================================
def classify_error(e):
    """Turn a ClientError into a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "NoSuchEntity": "Resource no longer exists",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "Throttling": "Request throttled by AWS - try again later",
    }
    return reasons.get(code, f"AWS error ({code})")


def get_active_access_keys(iam, username):
    key_ids = []
    paginator = iam.get_paginator("list_access_keys")
    for page in paginator.paginate(UserName=username):
        for meta in page.get("AccessKeyMetadata", []):
            if meta.get("Status") == "Active":
                key_ids.append(meta["AccessKeyId"])
    return key_ids


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nService Scope: IAM (Global Service)\n")

    try:
        users = []
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            users.extend(page.get("Users", []))
    except ClientError as e:
        print(f"[FATAL] Unable to list IAM users: {classify_error(e)}")
        sys.exit(1)

    for user in tqdm(users, desc="Scanning IAM Users"):
        username = user["UserName"]
        user_arn = user["Arn"]
        total_checked += 1

        try:
            key_ids = get_active_access_keys(iam, username)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not list access keys - {classify_error(e)}",
            })
            continue

        if not key_ids:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "COMPLIANT",
                "Evidence": "User has no active long-lived access keys",
            })
            continue

        misused_services = set()
        lookup_failed = False

        for key_id in key_ids:
            try:
                usage = iam.get_access_key_last_used(AccessKeyId=key_id)
                service = usage.get("AccessKeyLastUsed", {}).get("ServiceName")
                if service and service != "N/A" and service.lower() not in ALLOWED_SERVICES:
                    misused_services.add(service)
            except ClientError:
                lookup_failed = True

        if misused_services:
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": (
                    "Active access key(s) last used against non-IAM/STS "
                    f"service(s): {', '.join(sorted(misused_services))}"
                ),
            })
        elif lookup_failed:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "SKIPPED",
                "Evidence": "Could not determine last-used service for one or more access keys",
            })
        else:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "COMPLIANT",
                "Evidence": "Active access key(s) present but never used, or only used against IAM/STS",
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"{CHECK_ID}_{account_id}.csv"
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
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"[FATAL] Authentication failed: {e}")
        sys.exit(1)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    csv_file = write_csv(results, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")


if __name__ == "__main__":
    main()
