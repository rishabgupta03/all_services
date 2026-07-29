#!/usr/bin/env python3
"""
Control:  iam_inline_policy_no_full_access_to_cloudtrail
Title:    Inline IAM policy does not allow 'cloudtrail:*' privileges
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_inline_policy_no_full_access_to_cloudtrail"
CONTROL_TITLE = "Inline IAM policy does not allow 'cloudtrail:*' privileges"

# Either of these granted action patterns gives full CloudTrail admin.
FULL_CLOUDTRAIL_PATTERNS = {"*", "cloudtrail:*"}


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
# IAM is a global service - inline policies on users/groups/roles are
# not region-scoped, so this scans once against the global IAM
# endpoint instead of looping over get_regions(). A single "global"
# pseudo-region keeps the CSV shape identical to the regional scripts.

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


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def collect_inline_targets(iam, results, skipped_counter):
    """Return a list of (entity_type, entity_name, entity_arn, policy_name)
    for every inline policy on every user, group, and role. Listing
    failures for one entity type are recorded as a skipped row and do
    not stop the other entity types from being scanned.
    """
    targets = []

    entity_specs = [
        ("user", "list_users", "Users", "UserName", "list_user_policies", "PolicyNames"),
        ("group", "list_groups", "Groups", "GroupName", "list_group_policies", "PolicyNames"),
        ("role", "list_roles", "Roles", "RoleName", "list_role_policies", "PolicyNames"),
    ]

    for entity_type, list_op, list_key, name_key, policy_op, policy_key in entity_specs:
        try:
            entities = []
            for page in iam.get_paginator(list_op).paginate():
                entities.extend(page.get(list_key, []))
        except ClientError as e:
            skipped_counter[0] += 1
            results.append({
                "Region": GLOBAL_REGION,
                "ResourceId": f"{entity_type}s (listing)",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        for entity in entities:
            name = entity[name_key]
            arn = entity.get("Arn", "N/A")
            try:
                policy_names = []
                for page in iam.get_paginator(policy_op).paginate(**{name_key: name}):
                    policy_names.extend(page.get(policy_key, []))
            except ClientError as e:
                skipped_counter[0] += 1
                results.append({
                    "Region": GLOBAL_REGION,
                    "ResourceId": name,
                    "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })
                continue

            for policy_name in policy_names:
                targets.append((entity_type, name, arn, policy_name))

    return targets


def get_inline_policy_document(iam, entity_type, entity_name, policy_name):
    if entity_type == "user":
        resp = iam.get_user_policy(UserName=entity_name, PolicyName=policy_name)
    elif entity_type == "group":
        resp = iam.get_group_policy(GroupName=entity_name, PolicyName=policy_name)
    else:
        resp = iam.get_role_policy(RoleName=entity_name, PolicyName=policy_name)
    return resp["PolicyDocument"]


def grants_full_cloudtrail_access(document):
    """True if any unconditional Allow statement grants '*' or
    'cloudtrail:*'. Statements with a Condition are excluded since a
    condition can narrow the grant enough to no longer be full access.
    """
    for statement in _as_list(document.get("Statement")):
        if statement.get("Effect") != "Allow" or statement.get("Condition"):
            continue
        actions = {a.lower() for a in _as_list(statement.get("Action"))}
        if actions & FULL_CLOUDTRAIL_PATTERNS:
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
    skipped_counter = [0]

    targets = collect_inline_targets(iam, results, skipped_counter)

    for entity_type, entity_name, entity_arn, policy_name in tqdm(
        targets, desc="Checking inline policies for CloudTrail access"
    ):
        resource_id = f"{entity_type}:{entity_name}/{policy_name}"
        total_checked += 1

        try:
            document = get_inline_policy_document(iam, entity_type, entity_name, policy_name)

            if grants_full_cloudtrail_access(document):
                status = "NON_COMPLIANT"
                evidence = "Inline policy allows 'cloudtrail:*' (or '*') privileges"
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = "Inline policy does not allow 'cloudtrail:*' privileges"
                compliant += 1

        except ClientError as e:
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped_counter[0] += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": resource_id,
            "ResourceArn": entity_arn,
            "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped_counter[0]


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
