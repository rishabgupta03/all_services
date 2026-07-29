#!/usr/bin/env python3
"""
Control:  iam_customer_attached_policy_no_administrative_privileges
Title:    Attached IAM customer-managed policy does not allow '*:*' administrative privileges
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_customer_attached_policy_no_administrative_privileges"
CONTROL_TITLE = (
    "Attached IAM customer-managed policy does not allow '*:*' administrative privileges"
)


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
# IAM is a global service - customer-managed policies are not
# region-scoped, so this scans once against the global IAM endpoint
# instead of looping over get_regions(). A single "global" pseudo-
# region keeps the CSV shape identical to the regional scripts.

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


def list_attached_customer_policies(iam):
    """Only customer-managed (Local scope) policies that are attached
    to at least one user/group/role."""
    policies = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local", OnlyAttached=True):
        policies.extend(page.get("Policies", []))
    return policies


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statement_grants_full_admin(statement):
    """A statement grants '*:*' admin access if it Allows Action '*'
    on Resource '*' (with no narrowing Condition)."""
    if statement.get("Effect") != "Allow":
        return False
    if statement.get("Condition"):
        # A condition narrows the grant - don't flag it as unconditional admin.
        return False
    actions = _as_list(statement.get("Action"))
    resources = _as_list(statement.get("Resource"))
    return "*" in actions and "*" in resources


def policy_has_admin_statement(iam, policy_arn, version_id):
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
    document = version["PolicyVersion"]["Document"]
    statements = _as_list(document.get("Statement"))
    return any(statement_grants_full_admin(s) for s in statements)


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam", region_name="us-east-1")  # IAM API endpoint is global

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    try:
        policies = list_attached_customer_policies(iam)
    except ClientError as e:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, 0, 0, 0, 1

    for policy in tqdm(policies, desc="Checking customer-managed policies"):
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]
        total_checked += 1

        try:
            has_admin = policy_has_admin_statement(iam, policy_arn, policy["DefaultVersionId"])

            if has_admin:
                status = "NON_COMPLIANT"
                evidence = "Policy allows '*' actions on '*' resources (full admin access)"
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = "Policy does not grant unconditional '*:*' admin access"
                compliant += 1

        except ClientError as e:
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": policy_name,
            "ResourceArn": policy_arn,
            "Status": status,
            "Evidence": evidence,
        })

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
