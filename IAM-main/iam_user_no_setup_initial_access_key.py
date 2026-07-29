#!/usr/bin/env python3
"""
Control ID   : iam_user_no_setup_initial_access_key
Title        : IAM user does not have active access keys that have never
               been used

Description  : For every IAM user, this control fails if the user has one
               or more ACTIVE access keys that have never been used since
               creation (i.e. AccessKeyLastUsed has no LastUsedDate).
               Keys that are Inactive are not evaluated - only active,
               never-used keys represent unnecessary standing risk.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_user_no_setup_initial_access_key"
CONTROL_TITLE = "IAM user does not have active access keys that have never been used"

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

def classify_client_error(error: ClientError) -> str:
    """One place to turn a ClientError into a short, readable reason."""
    code = error.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException"):
        return "Access denied"
    if code in ("Throttling", "ThrottlingException", "TooManyRequestsException"):
        return "Throttled by AWS API"
    if code == "NoSuchEntity":
        return "Entity not found"
    return f"AWS error ({code})"


def find_unused_active_keys(iam, user_name):
    """
    Returns (has_violation: bool, evidence: str) for a single IAM user by
    checking every ACTIVE access key for a LastUsedDate.
    """
    keys = iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
    active_keys = [k for k in keys if k["Status"] == "Active"]

    if not active_keys:
        return False, "User has no active access keys"

    never_used = []
    for key in active_keys:
        last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
        if "LastUsedDate" not in last_used.get("AccessKeyLastUsed", {}):
            never_used.append(key["AccessKeyId"])

    if never_used:
        return True, f"Active but never used: {', '.join(never_used)}"

    return False, f"All {len(active_keys)} active access key(s) have been used at least once"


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

    try:
        users = []
        paginator = iam.get_paginator("list_users")
        for page in paginator.paginate():
            users.extend(page["Users"])
    except ClientError as e:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list IAM users - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    for user in tqdm(users, desc="Checking IAM user access keys"):
        user_name = user["UserName"]
        user_arn = user["Arn"]
        total_checked += 1

        try:
            has_violation, evidence = find_unused_active_keys(iam, user_name)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": user_name,
                "ResourceArn": user_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            continue

        status = "NON_COMPLIANT" if has_violation else "COMPLIANT"
        compliant += status == "COMPLIANT"
        non_compliant += status == "NON_COMPLIANT"

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": user_name,
            "ResourceArn": user_arn,
            "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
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
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_ID}")
    print(f"TITLE  : {CONTROL_TITLE}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
