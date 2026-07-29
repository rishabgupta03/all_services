#!/usr/bin/env python3
"""
Check ID : iam_customer_unattached_policy_no_administrative_privileges
Control  : Unattached customer managed IAM policy does not allow '*:*'
           administrative privileges

Logic
-----
For every customer managed IAM policy (Scope="Local"):
  - Skip policies that are still attached somewhere (AttachmentCount > 0) -
    this control only cares about unattached/orphaned policies.
  - Fetch the default policy version document.
  - Inspect each statement: if it has Effect=Allow, Action includes "*"
    (or "*:*"), and Resource includes "*" -> the policy grants full
    administrative privileges -> NON_COMPLIANT.
  - Otherwise -> COMPLIANT.
  - If the document/version can't be retrieved -> SKIPPED.

IAM is a global service, so there is no per-region scan here.
"""

import argparse
import csv
import sys
import urllib.parse

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = (
    "Unattached customer managed IAM policy does not allow '*:*' "
    "administrative privileges"
)
CHECK_ID = "iam_customer_unattached_policy_no_administrative_privileges"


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
        "NoSuchEntity": "Policy or policy version no longer exists",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "Throttling": "Request throttled by AWS - try again later",
    }
    return reasons.get(code, f"AWS error ({code})")


def _as_list(value):
    """IAM statement fields can be a single string or a list of strings."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_admin_statement(statement):
    """Return True if a single policy statement grants full '*:*' access."""
    if statement.get("Effect") != "Allow":
        return False

    actions = {a.strip() for a in _as_list(statement.get("Action"))}
    resources = {r.strip() for r in _as_list(statement.get("Resource"))}

    grants_all_actions = "*" in actions
    grants_all_resources = "*" in resources

    return grants_all_actions and grants_all_resources


def policy_grants_admin(iam, policy_arn, default_version_id):
    """Fetch the default policy version and check for '*:*' privileges."""
    version = iam.get_policy_version(
        PolicyArn=policy_arn, VersionId=default_version_id
    )
    document = version["PolicyVersion"]["Document"]

    # Older SDK responses can return the document URL-encoded as a string.
    if isinstance(document, str):
        document = urllib.parse.unquote(document)

    statements = document.get("Statement", [])
    statements = statements if isinstance(statements, list) else [statements]

    return any(is_admin_statement(stmt) for stmt in statements)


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
        policies = []
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local", OnlyAttached=False):
            policies.extend(page.get("Policies", []))
    except ClientError as e:
        print(f"[FATAL] Unable to list customer managed policies: {classify_error(e)}")
        sys.exit(1)

    unattached_policies = [p for p in policies if p.get("AttachmentCount", 0) == 0]

    print(f"Customer Managed Policies Found : {len(policies)}")
    print(f"Unattached Policies To Evaluate : {len(unattached_policies)}\n")

    for policy in tqdm(unattached_policies, desc="Scanning Unattached Policies"):
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]
        default_version_id = policy["DefaultVersionId"]
        total_checked += 1

        try:
            grants_admin = policy_grants_admin(iam, policy_arn, default_version_id)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": policy_name,
                "ResourceArn": policy_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not evaluate policy document - {classify_error(e)}",
            })
            continue

        if grants_admin:
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": policy_name,
                "ResourceArn": policy_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": (
                    "Unattached policy contains a statement allowing "
                    "Action='*' on Resource='*' (full administrative access)"
                ),
            })
        else:
            compliant += 1
            results.append({
                "Account": account_id,
                "Region": "Global",
                "ResourceId": policy_name,
                "ResourceArn": policy_arn,
                "Status": "COMPLIANT",
                "Evidence": "Unattached policy does not grant '*:*' administrative privileges",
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
