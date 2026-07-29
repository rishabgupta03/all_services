#!/usr/bin/env python3
"""
Control:  iam_policy_allows_privilege_escalation
Title:    Customer managed IAM policy does not allow actions that can lead to privilege escalation
"""

import argparse
import csv
import fnmatch

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_policy_allows_privilege_escalation"
CONTROL_TITLE = (
    "Customer managed IAM policy does not allow actions that can lead to privilege escalation"
)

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

# Actions that let you take over an EXISTING resource that already has
# a privileged role/identity attached to it, without ever needing
# iam:PassRole yourself. Example: a Lambda function that already has
# an execution role attached - if you can rewrite its code and invoke
# it, it runs as that role, no PassRole required. This is a distinct
# escalation class from PASSROLE_COMBO_ACTIONS (which covers creating
# a *new* privileged resource) and is only meaningful when the grant
# targets a specific existing resource ARN rather than "*" - a
# wildcard resource with e.g. ListFunctions is not evidence of any
# real function being hijackable.
RESOURCE_HIJACK_ACTIONS = {
    "lambda:updatefunctioncode",
    "lambda:updatefunctionconfiguration",
    "lambda:invokefunction",
    "lambda:addpermission",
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


def list_customer_policies(iam):
    """All customer-managed policies, attached or not."""
    policies = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):
        policies.extend(page.get("Policies", []))
    return policies


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def granted_statements(document):
    """Return (actions, resources) pairs for unconditional Allow statements.

    Statements with a Condition are excluded since a condition can narrow
    the grant enough to no longer be a straightforward escalation path.
    Keeping actions/resources paired per-statement (instead of flattening
    every action across the whole policy into one set) matters: an action
    granted on one resource shouldn't be treated as if it were granted on
    a completely different, unrelated resource in another statement.
    """
    entries = []
    for statement in _as_list(document.get("Statement")):
        if statement.get("Effect") != "Allow" or statement.get("Condition"):
            continue
        actions = {a.lower() for a in _as_list(statement.get("Action"))}
        resources = [r.lower() for r in _as_list(statement.get("Resource"))]
        if actions:
            entries.append((actions, resources))
    return entries


def resource_could_be_iam(resources):
    """Whether a statement's Resource element could plausibly cover an IAM
    resource. IAM privilege-escalation actions (CreatePolicyVersion,
    AttachRolePolicy, PassRole, etc.) only matter if they can actually be
    exercised against an IAM resource - a statement scoped to, say, a
    single S3 bucket ARN can carry Action: "*" without granting any real
    IAM capability, because AWS still evaluates the resource on each API
    call and it won't match.
    """
    if not resources:
        # No Resource element at all (unusual, but treat conservatively).
        return True
    for r in resources:
        if r == "*" or r.startswith("arn:aws:iam::") or r.startswith("arn:aws:iam:"):
            return True
    return False


def resource_is_specific(resources):
    """Whether a statement's Resource element names one or more specific
    resource ARNs rather than a wildcard. Used for the resource-hijack
    check: granting e.g. lambda:UpdateFunctionCode on "*" just means "no
    Lambda functions exist to target yet or this is scoped elsewhere" -
    it isn't evidence of a specific already-existing privileged function
    that can be hijacked. A specific ARN, by contrast, points at a real
    function that presumably already exists (and may already have an
    execution role attached).
    """
    if not resources:
        return False
    return any(r != "*" and not r.endswith(":*") for r in resources)


def find_privilege_escalation(document):
    """Return an evidence string if the policy grants a known escalation
    path, otherwise None."""
    entries = granted_statements(document)
    if not entries:
        return None

    # 1. Single-action escalation paths, only counted when the granting
    #    statement's Resource could actually reach an IAM resource.
    for actions, resources in entries:
        if not resource_could_be_iam(resources):
            continue
        for dangerous in PRIV_ESC_SINGLE_ACTIONS:
            if any(fnmatch.fnmatch(dangerous, pattern) for pattern in actions):
                return (
                    f"Allows '{dangerous}' on resource {resources}, "
                    "a known privilege escalation action"
                )

    # 2. iam:PassRole combined with a service action that can run code
    #    with a passed role. PassRole itself must be scoped to a
    #    plausible IAM resource; the combo action is checked wherever it
    #    is granted (it doesn't need to be in the same statement).
    has_passrole = any(
        resource_could_be_iam(resources)
        and any(fnmatch.fnmatch("iam:passrole", pattern) for pattern in actions)
        for actions, resources in entries
    )
    if has_passrole:
        for actions, _resources in entries:
            for combo in PASSROLE_COMBO_ACTIONS:
                if any(fnmatch.fnmatch(combo, pattern) for pattern in actions):
                    return (
                        f"Allows 'iam:PassRole' combined with '{combo}' "
                        "(known escalation path)"
                    )

    # 3. Resource-hijack: actions that let you rewrite/invoke an EXISTING
    #    resource that likely already has a privileged role attached
    #    (e.g. a Lambda function's execution role), with no PassRole
    #    needed at all. Only counted when scoped to a specific resource
    #    ARN, since that's what points at a real, already-provisioned
    #    resource rather than a purely theoretical wildcard grant.
    for actions, resources in entries:
        if not resource_is_specific(resources):
            continue
        for dangerous in RESOURCE_HIJACK_ACTIONS:
            if any(fnmatch.fnmatch(dangerous, pattern) for pattern in actions):
                return (
                    f"Allows '{dangerous}' on specific resource {resources}, "
                    "which may already have a privileged role attached "
                    "(escalation via existing-resource hijack, no PassRole needed)"
                )

    return None


def policy_privilege_escalation(iam, policy_arn, version_id):
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
    document = version["PolicyVersion"]["Document"]
    return find_privilege_escalation(document)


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
        policies = list_customer_policies(iam)
    except ClientError as e:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, 0, 0, 0, 1

    for policy in tqdm(policies, desc="Checking customer-managed policies for escalation"):
        policy_name = policy["PolicyName"]
        policy_arn = policy["Arn"]
        total_checked += 1

        try:
            escalation = policy_privilege_escalation(iam, policy_arn, policy["DefaultVersionId"])

            if escalation:
                status = "NON_COMPLIANT"
                evidence = escalation
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = "Policy does not grant a known privilege escalation path"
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
