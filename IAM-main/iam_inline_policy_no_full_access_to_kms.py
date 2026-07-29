#!/usr/bin/env python3
"""
Control ID   : iam_inline_policy_no_full_access_to_kms
Title        : Inline IAM policy does not allow kms:* privileges

Description  : Checks every INLINE policy in the account - across users,
               groups, AND roles (inline policies live on the principal
               itself, unlike customer managed policies which are
               standalone objects). Flags any Allow statement whose
               Action includes "kms:*" or the fully-open "*" (which
               implicitly grants kms:* too).

This is the inline-policy counterpart to iam_policy_no_full_access_to_kms
(which only looks at customer managed policies). The two are separate
controls because inline and managed policies are different objects with
different list/get APIs.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_inline_policy_no_full_access_to_kms"
CONTROL_TITLE = "Inline IAM policy does not allow kms:* privileges"
BLOCKED_SERVICE_PREFIX = "kms"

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
    exact wildcard actions ("kms:*" or "*") found on Allow statements.
    Empty list means no full-service-access grant found.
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


def list_inline_policy_targets(iam):
    """
    Returns a list of every inline policy in the account, across users,
    groups, and roles, as dicts: {type, name, arn, policy_name}.
    """
    targets = []

    users = []
    for page in iam.get_paginator("list_users").paginate():
        users.extend(page["Users"])
    for user in users:
        for policy_name in iam.list_user_policies(UserName=user["UserName"])["PolicyNames"]:
            targets.append({
                "type": "user", "name": user["UserName"], "arn": user["Arn"], "policy_name": policy_name,
            })

    groups = []
    for page in iam.get_paginator("list_groups").paginate():
        groups.extend(page["Groups"])
    for group in groups:
        for policy_name in iam.list_group_policies(GroupName=group["GroupName"])["PolicyNames"]:
            targets.append({
                "type": "group", "name": group["GroupName"], "arn": group["Arn"], "policy_name": policy_name,
            })

    roles = []
    for page in iam.get_paginator("list_roles").paginate():
        roles.extend(page["Roles"])
    for role in roles:
        for policy_name in iam.list_role_policies(RoleName=role["RoleName"])["PolicyNames"]:
            targets.append({
                "type": "role", "name": role["RoleName"], "arn": role["Arn"], "policy_name": policy_name,
            })

    return targets


def get_inline_document(iam, target):
    """Fetches the policy document for one inline policy target."""
    if target["type"] == "user":
        return iam.get_user_policy(
            UserName=target["name"], PolicyName=target["policy_name"]
        )["PolicyDocument"]
    if target["type"] == "group":
        return iam.get_group_policy(
            GroupName=target["name"], PolicyName=target["policy_name"]
        )["PolicyDocument"]
    return iam.get_role_policy(
        RoleName=target["name"], PolicyName=target["policy_name"]
    )["PolicyDocument"]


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
        targets = list_inline_policy_targets(iam)
    except ClientError as e:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not enumerate inline policies - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    for target in tqdm(targets, desc="Checking inline policies"):
        resource_id = f"{target['type']}:{target['name']}/{target['policy_name']}"
        total_checked += 1

        try:
            document = get_inline_document(iam, target)
            matches = find_full_access_statements(document, BLOCKED_SERVICE_PREFIX)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": resource_id,
                "ResourceArn": target["arn"],
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            continue

        if matches:
            status = "NON_COMPLIANT"
            evidence = f"Allow statement grants: {', '.join(sorted(set(matches)))}"
        else:
            status = "COMPLIANT"
            evidence = f"No statement grants {BLOCKED_SERVICE_PREFIX}:* or full (*) access"

        compliant += status == "COMPLIANT"
        non_compliant += status == "NON_COMPLIANT"

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": resource_id,
            "ResourceArn": target["arn"],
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
