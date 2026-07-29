#!/usr/bin/env python3
"""
Control:  iam_role_cross_account_readonlyaccess_policy
Title:    IAM role does not grant ReadOnlyAccess to external AWS accounts
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_role_cross_account_readonlyaccess_policy"
CONTROL_TITLE = "IAM role does not grant ReadOnlyAccess to external AWS accounts"

READONLY_POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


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
# IAM is a global service - roles and their trust policies are not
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


def list_all_roles(iam):
    roles = []
    paginator = iam.get_paginator("list_roles")
    for page in paginator.paginate():
        roles.extend(page.get("Roles", []))
    return roles


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def extract_account_id(principal_value):
    """Pull an account ID out of an AWS principal entry.

    Accepts a bare account ID ("123456789012"), a full ARN
    ("arn:aws:iam::123456789012:role/X"), or "*" (wildcard - treated
    as external since it isn't scoped to this account).
    """
    if principal_value == "*":
        return "*"
    parts = principal_value.split(":")
    if len(parts) >= 5 and parts[0] == "arn":
        return parts[4]
    if principal_value.isdigit():
        return principal_value
    return None


def external_trusted_accounts(trust_document, own_account_id):
    """Return the set of external (non-self) AWS account IDs allowed
    to assume this role."""
    external = set()
    for statement in _as_list(trust_document.get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        if not isinstance(principal, dict):
            continue
        for value in _as_list(principal.get("AWS")):
            account_id = extract_account_id(value)
            if account_id and account_id != own_account_id:
                external.add(account_id)
    return external


def role_has_readonly_attached(iam, role_name):
    paginator = iam.get_paginator("list_attached_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy in page.get("AttachedPolicies", []):
            if policy.get("PolicyArn") == READONLY_POLICY_ARN:
                return True
    return False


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
        roles = list_all_roles(iam)
    except ClientError as e:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, 0, 0, 0, 1

    for role in tqdm(roles, desc="Checking roles trusted by external accounts"):
        role_name = role["RoleName"]
        role_arn = role.get("Arn", f"arn:aws:iam::{account_id}:role/{role_name}")

        trust_document = role.get("AssumeRolePolicyDocument", {})
        external_accounts = external_trusted_accounts(trust_document, account_id)

        if not external_accounts:
            # Only trusted within this account (or by services/federated
            # identities) - out of scope for this cross-account control.
            continue

        total_checked += 1
        try:
            if role_has_readonly_attached(iam, role_name):
                status = "NON_COMPLIANT"
                evidence = (
                    f"Role trusts external account(s) {sorted(external_accounts)} and has "
                    "ReadOnlyAccess attached"
                )
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = (
                    f"Role trusts external account(s) {sorted(external_accounts)} but does not "
                    "have ReadOnlyAccess attached"
                )
                compliant += 1

        except ClientError as e:
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": role_name,
            "ResourceArn": role_arn,
            "Status": status,
            "Evidence": evidence,
        })

    if total_checked == 0:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "COMPLIANT",
            "Evidence": "No roles trust an external AWS account",
        })
        total_checked = 1
        compliant = 1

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
