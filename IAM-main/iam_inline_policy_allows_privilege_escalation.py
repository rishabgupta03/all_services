#!/usr/bin/env python3
"""
Control:  iam_inline_policy_allows_privilege_escalation
Title:    IAM inline policy does not allow privilege escalation
"""

import argparse
import csv
import fnmatch

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_inline_policy_allows_privilege_escalation"
CONTROL_TITLE = "IAM inline policy does not allow privilege escalation"

# Single IAM actions that, on their own, are well-known privilege
# escalation paths (based on the widely-referenced Rhino Security
# Labs IAM privilege escalation research). This is the most common
# subset, not the full exhaustive list - extend it here if a
# stricter review is needed.
PRIV_ESC_SINGLE_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putgrouppolicy",
    "iam:putrolepolicy",
    "iam:addusertogroup",
    "iam:updateassumerolepolicy",
}

# Actions that become an escalation path only when combined with
# iam:PassRole (pass a privileged role to a service that will run
# code with it).
PASSROLE_COMBO_ACTIONS = {
    "ec2:runinstances",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "lambda:invokefunction",
    "glue:createdevendpoint",
    "glue:updatedevendpoint",
    "datapipeline:createpipeline",
    "cloudformation:createstack",
}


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


def granted_actions(document):
    """Actions granted by unconditional Allow statements only. Statements
    with a Condition are excluded since a condition can narrow the
    grant enough to no longer be a straightforward escalation path.
    """
    actions = set()
    for statement in _as_list(document.get("Statement")):
        if statement.get("Effect") != "Allow" or statement.get("Condition"):
            continue
        actions.update(a.lower() for a in _as_list(statement.get("Action")))
    return actions


def find_privilege_escalation(document):
    """Return an evidence string if the policy grants a known escalation
    path, otherwise None."""
    actions = granted_actions(document)
    if not actions:
        return None

    for dangerous in PRIV_ESC_SINGLE_ACTIONS:
        if any(fnmatch.fnmatch(dangerous, pattern) for pattern in actions):
            return f"Allows '{dangerous}', a known privilege escalation action"

    if any(fnmatch.fnmatch("iam:passrole", pattern) for pattern in actions):
        for combo in PASSROLE_COMBO_ACTIONS:
            if any(fnmatch.fnmatch(combo, pattern) for pattern in actions):
                return f"Allows 'iam:PassRole' combined with '{combo}' (known escalation path)"

    return None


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
        targets, desc="Checking inline policies"
    ):
        resource_id = f"{entity_type}:{entity_name}/{policy_name}"
        total_checked += 1

        try:
            document = get_inline_policy_document(iam, entity_type, entity_name, policy_name)
            escalation = find_privilege_escalation(document)

            if escalation:
                status = "NON_COMPLIANT"
                evidence = escalation
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = "Inline policy does not grant a known privilege escalation path"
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
