#!/usr/bin/env python3
"""
Control      : Amazon Bedrock API key does not have administrative privileges,
               privilege escalation paths, or full Bedrock service access
Scope        : Every IAM user holding a Bedrock long-term API key (service-specific
               credential, ServiceName=bedrock.amazonaws.com). Evaluates the user's
               EFFECTIVE permissions: directly attached managed/inline policies PLUS
               policies attached via any IAM Groups the user belongs to.
Notes        : IAM is a global service - this control runs once, not per-region.
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
import json
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "Bedrock API Key - No Admin / Escalation / Full Bedrock Access"

# Known IAM privilege-escalation indicator: broad IAM write/admin-adjacent actions.
# Kept intentionally simple per scope decision (no multi-permission chain detection).
IAM_ESCALATION_INDICATORS = {
    "iam:*", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy", "iam:attachgrouppolicy", "iam:attachrolepolicy",
    "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy",
    "iam:createaccesskey", "iam:updateassumerolepolicy", "iam:passrole",
    "iam:addusertogroup", "iam:updatelogindefaults",
}

# Mutating-verb prefixes used to detect "full Bedrock access in disguise"
# (broad explicit action list achieving the same effect as bedrock:*)
BEDROCK_MUTATING_PREFIXES = ("bedrock:create", "bedrock:put", "bedrock:delete", "bedrock:update")
BROAD_ACTION_THRESHOLD = 5

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    return f"Error: {str(e)}"


def as_list(value):
    """IAM policy Action/Resource fields can be a string or a list - normalize to list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def get_user_policy_documents(iam_client, username):
    """
    Collect every policy document (JSON) that applies to a user:
      - directly attached managed policies
      - inline user policies
      - managed + inline policies attached via any group the user belongs to
    Returns a list of policy documents (dicts).
    """
    documents = []

    # Directly attached managed policies
    for policy in iam_client.list_attached_user_policies(UserName=username)["AttachedPolicies"]:
        version_id = iam_client.get_policy(PolicyArn=policy["PolicyArn"])["Policy"]["DefaultVersionId"]
        doc = iam_client.get_policy_version(PolicyArn=policy["PolicyArn"], VersionId=version_id)
        documents.append(doc["PolicyVersion"]["Document"])

    # Inline user policies
    for policy_name in iam_client.list_user_policies(UserName=username)["PolicyNames"]:
        doc = iam_client.get_user_policy(UserName=username, PolicyName=policy_name)
        documents.append(doc["PolicyDocument"])

    # Group-attached policies (managed + inline)
    for group in iam_client.list_groups_for_user(UserName=username)["Groups"]:
        group_name = group["GroupName"]
        for policy in iam_client.list_attached_group_policies(GroupName=group_name)["AttachedPolicies"]:
            version_id = iam_client.get_policy(PolicyArn=policy["PolicyArn"])["Policy"]["DefaultVersionId"]
            doc = iam_client.get_policy_version(PolicyArn=policy["PolicyArn"], VersionId=version_id)
            documents.append(doc["PolicyVersion"]["Document"])
        for policy_name in iam_client.list_group_policies(GroupName=group_name)["PolicyNames"]:
            doc = iam_client.get_group_policy(GroupName=group_name, PolicyName=policy_name)
            documents.append(doc["PolicyDocument"])

    return documents


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_statement(statement, findings):
    """Inspect a single Allow statement and append any violation reasons to findings."""
    if statement.get("Effect") != "Allow":
        return

    actions = [a.lower() for a in as_list(statement.get("Action"))]
    resources = as_list(statement.get("Resource"))
    has_wildcard_resource = "*" in resources

    # 1) Full AWS admin: Action "*" with Resource "*"
    if "*" in actions and has_wildcard_resource:
        findings.add("Full AdministratorAccess-equivalent statement (Action:* on Resource:*)")

    # 2) Full Bedrock access: literal bedrock:* wildcard
    if any(a == "bedrock:*" for a in actions):
        findings.add("Wildcard 'bedrock:*' action grants full Bedrock service access")

    # 3) Full Bedrock access in disguise: broad explicit mutating actions + Resource:*
    if has_wildcard_resource:
        mutating_count = sum(1 for a in actions if a.startswith(BEDROCK_MUTATING_PREFIXES))
        if mutating_count >= BROAD_ACTION_THRESHOLD:
            findings.add(
                f"{mutating_count} broad bedrock Create/Put/Delete/Update actions on Resource:* "
                f"(equivalent to full Bedrock access)"
            )

    # 4) IAM privilege-escalation indicators
    matched = sorted(set(actions) & IAM_ESCALATION_INDICATORS)
    if matched:
        findings.add(f"IAM escalation-capable action(s) granted: {', '.join(matched)}")


def evaluate_user(policy_documents):
    """Evaluate all policy documents for a user and return (status, evidence)."""
    findings = set()

    for doc in policy_documents:
        statements = doc.get("Statement", [])
        statements = statements if isinstance(statements, list) else [statements]
        for stmt in statements:
            evaluate_statement(stmt, findings)

    if findings:
        return "NON_COMPLIANT", "; ".join(sorted(findings))
    return "COMPLIANT", "No admin, escalation, or full-Bedrock-access grants found in effective policies"


# ==================================================
# DRIVER
# ==================================================
def check_control(session, account_id):
    iam_client = session.client("iam")
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    try:
        paginator = iam_client.get_paginator("list_users")
        all_users = [u for page in paginator.paginate() for u in page.get("Users", [])]
    except ClientError as e:
        results.append({
            "Region": "global", "ResourceType": "IAMUser", "ResourceId": "N/A",
            "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
        })
        return results, 0, 0, 0, 1

    for user in tqdm(all_users, desc="Scanning IAM Users for Bedrock API keys"):
        username = user["UserName"]
        user_arn = user["Arn"]

        try:
            creds = iam_client.list_service_specific_credentials(
                UserName=username, ServiceName="bedrock.amazonaws.com"
            )["ServiceSpecificCredentials"]
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": "global", "ResourceType": "IAMUser", "ResourceId": username,
                "ResourceArn": user_arn, "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        if not creds:
            continue  # user has no Bedrock API key - not in scope, not counted at all

        for cred in creds:
            cred_id = cred.get("ServiceSpecificCredentialId", "N/A")
            cred_status = cred.get("Status", "Unknown")
            resource_id = f"{username} (key: {cred_id})"
            total_checked += 1

            if cred_status != "Active":
                skipped += 1
                results.append({
                    "Region": "global", "ResourceType": "BedrockAPIKey", "ResourceId": resource_id,
                    "ResourceArn": user_arn, "Status": "SKIPPED",
                    "Evidence": f"Key status is '{cred_status}' - not actively usable, skipping permission check"
                })
                continue

            try:
                policy_documents = get_user_policy_documents(iam_client, username)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": "global", "ResourceType": "BedrockAPIKey", "ResourceId": resource_id,
                    "ResourceArn": user_arn, "Status": "SKIPPED", "Evidence": classify_error(e)
                })
                continue

            status, evidence = evaluate_user(policy_documents)
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1
            results.append({
                "Region": "global", "ResourceType": "BedrockAPIKey", "ResourceId": resource_id,
                "ResourceArn": user_arn, "Status": status, "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"bedrock_apikey_privilege_check_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})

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
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    print("\nIAM is a global service - scanning all IAM users for Bedrock API keys (no per-region scan)\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()