#!/usr/bin/env python3
"""
Check ID : iam_user_mfa_enabled_console_access
Control  : IAM user has MFA enabled for console access or no console
           password is set

Logic
-----
For every IAM user:
  - Check whether a console login profile exists (iam:GetLoginProfile).
      - NoSuchEntity -> the user has no console password at all
        -> COMPLIANT (nothing to protect with MFA).
  - If a login profile exists (console access is possible):
      - List MFA devices (iam:ListMFADevices).
      - At least one device attached (hardware or virtual) -> COMPLIANT.
      - No devices attached -> NON_COMPLIANT.

IAM is a global service, so there is no per-region scan here.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = (
    "IAM user has MFA enabled for console access or no console password is set"
)
CHECK_ID = "iam_user_mfa_enabled_console_access"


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
        "InvalidClientTokenId": "Invalid/expired credentials",
        "Throttling": "Request throttled by AWS - try again later",
    }
    return reasons.get(code, f"AWS error ({code})")


def has_console_login_profile(iam, username):
    """Return True if the user has a console password set, False if not."""
    try:
        iam.get_login_profile(UserName=username)
        return True
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "NoSuchEntity":
            return False
        raise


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
            console_access = has_console_login_profile(iam, username)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not determine console login status - {classify_error(e)}",
            })
            continue

        if not console_access:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "COMPLIANT",
                "Evidence": "No console password is set for this user",
            })
            continue

        try:
            devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not list MFA devices - {classify_error(e)}",
            })
            continue

        if devices:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "COMPLIANT",
                "Evidence": "Console password is set and MFA is enabled",
            })
        else:
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": "Console password is set but no MFA device is configured",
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
