#!/usr/bin/env python3
"""
Control ID   : iam_policy_no_full_access_to_cloudtrail
Title        : Customer managed IAM policy does not allow cloudtrail:*
               privileges

Description  : Checks every CUSTOMER MANAGED policy in the account (AWS
               managed policies are out of scope - you can't edit those
               anyway). For each policy's default version document, flags
               any Allow statement whose Action includes "cloudtrail:*"
               or the fully-open "*" (which implicitly grants
               cloudtrail:* too).

This checks the policy DEFINITION, not who it's attached to - so there is
no per-user/per-role loop; the loop is over customer managed policies
themselves.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_policy_no_full_access_to_cloudtrail"
CONTROL_TITLE = "Customer managed IAM policy does not allow cloudtrail:* privileges"
BLOCKED_SERVICE_PREFIX = "cloudtrail"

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


def find_full_access_statements(document, service_prefix):
    """
    Inspects a policy document's statements and returns a list of the
    exact wildcard actions ("cloudtrail:*" or "*") found on Allow
    statements. Empty list means no full-service-access grant found.
    """
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    matches = []
    wildcard_action = f"{service_prefix}:*"

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue

        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        for action in actions:
            if action == "*" or action.lower() == wildcard_action:
                matches.append(action)

    return matches


def evaluate_policy(iam, policy_summary, service_prefix):
    """
    Returns (has_violation: bool, evidence: str) for one customer managed
    policy by fetching its default version document.
    """
    policy_arn = policy_summary["Arn"]
    version_id = policy_summary["DefaultVersionId"]

    document = iam.get_policy_version(
        PolicyArn=policy_arn, VersionId=version_id
    )["PolicyVersion"]["Document"]

    matches = find_full_access_statements(document, service_prefix)

    if matches:
        return True, f"Allow statement grants: {', '.join(sorted(set(matches)))}"

    return False, f"No statement grants {service_prefix}:* or full (*) access"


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
        policies = []
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            policies.extend(page["Policies"])
    except ClientError as e:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list customer managed policies - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    for policy in tqdm(policies, desc="Checking customer managed policies"):
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]
        total_checked += 1

        try:
            has_violation, evidence = evaluate_policy(iam, policy, BLOCKED_SERVICE_PREFIX)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": policy_name,
                "ResourceArn": policy_arn,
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
