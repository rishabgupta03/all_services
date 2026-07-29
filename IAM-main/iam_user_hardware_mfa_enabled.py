#!/usr/bin/env python3
"""
Check ID : iam_user_hardware_mfa_enabled
Control  : IAM user has hardware MFA enabled

Logic
-----
For every IAM user:
  - List their MFA devices (iam:ListMFADevices).
  - A device is "virtual" if its SerialNumber matches an ARN returned by
    iam:ListVirtualMFADevices (virtual serial numbers look like
    arn:aws:iam::<account>:mfa/<name>). Anything else (a physical serial
    number, e.g. a YubiKey or hardware token) counts as hardware MFA.
  - If the user has at least one non-virtual (hardware) device attached
    -> COMPLIANT.
  - If the user has no MFA devices, or only virtual MFA devices
    -> NON_COMPLIANT.

IAM is a global service, so there is no per-region scan here.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "IAM user has hardware MFA enabled"
CHECK_ID = "iam_user_hardware_mfa_enabled"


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


def get_virtual_mfa_serials(iam):
    """Serial numbers (ARNs) of all virtual MFA devices in the account."""
    serials = set()
    paginator = iam.get_paginator("list_virtual_mfa_devices")
    for page in paginator.paginate(AssignmentStatus="Any"):
        for device in page.get("VirtualMFADevices", []):
            serials.add(device["SerialNumber"])
    return serials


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

    try:
        virtual_serials = get_virtual_mfa_serials(iam)
    except ClientError as e:
        print(f"[FATAL] Unable to list virtual MFA devices: {classify_error(e)}")
        sys.exit(1)

    for user in tqdm(users, desc="Scanning IAM Users"):
        username = user["UserName"]
        user_arn = user["Arn"]
        total_checked += 1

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

        hardware_devices = [
            d["SerialNumber"] for d in devices
            if d.get("SerialNumber") not in virtual_serials
        ]

        if hardware_devices:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "COMPLIANT",
                "Evidence": f"Hardware MFA device attached: {hardware_devices[0]}",
            })
        elif devices:
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": "User has MFA enabled, but only with a virtual MFA device (no hardware MFA)",
            })
        else:
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": username,
                "ResourceArn": user_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": "User has no MFA device configured",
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
