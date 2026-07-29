#!/usr/bin/env python3

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "Inline IAM Policy Does Not Allow '*:*' Administrative Privileges"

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
# NOTE: IAM is a global service, so there is no REGIONS section here.
# Inline policies are evaluated once for the account across Users,
# Groups, and Roles.

def classify_error(e):
    """
    Maps a boto3/botocore exception to (status, evidence).
    One small function instead of a long if/else chain repeated
    throughout the control logic.
    """
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "UnknownError")

        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return "SKIPPED", f"Access denied while querying IAM ({code})"

        if code in ("Throttling", "ThrottlingException"):
            return "SKIPPED", f"Throttled by AWS API ({code})"

        if code == "NoSuchEntity":
            return "SKIPPED", "Identity or inline policy no longer exists"

        return "SKIPPED", f"Could not evaluate resource: {code}"

    if isinstance(e, BotoCoreError):
        return "SKIPPED", f"Could not reach IAM endpoint: {e}"

    return "SKIPPED", f"Unexpected error: {e}"


def _as_list(value):
    if value is None:
        return []
    return [value] if isinstance(value, str) else value


def document_allows_admin(document):
    """
    Flags a policy document as administrative if any Allow statement,
    with no Condition narrowing its scope, grants Action '*' on
    Resource '*'. A Condition means the wildcard is restricted, so
    such statements are not treated as full admin access.
    """
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue

        if "Condition" in stmt:
            continue

        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))

        if "*" in actions and "*" in resources:
            return True

    return False


def evaluate_inline_policy(identity_type, identity_name, identity_arn, policy_name,
                            document, account_id, results, counters):
    counters["total_checked"] += 1

    if document_allows_admin(document):
        status = "NON_COMPLIANT"
        counters["non_compliant"] += 1
        evidence = (
            f"Inline policy '{policy_name}' grants '*' action on '*' resource "
            f"with no condition (administrative access)"
        )
    else:
        status = "COMPLIANT"
        counters["compliant"] += 1
        evidence = f"Inline policy '{policy_name}' does not grant unrestricted '*:*' administrative access"

    results.append({
        "Account": account_id,
        "Region": "global",
        "ResourceId": f"{identity_type}/{identity_name}/{policy_name}",
        "ResourceArn": identity_arn,
        "Status": status,
        "Evidence": evidence
    })


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):

    account_id = get_account_id(session)
    client = session.client("iam")

    results = []
    counters = {"total_checked": 0, "compliant": 0, "non_compliant": 0, "skipped": 0}

    identity_sources = [
        ("user", "list_users", "Users", "UserName", "Arn", "list_user_policies", "get_user_policy", "UserName"),
        ("group", "list_groups", "Groups", "GroupName", "Arn", "list_group_policies", "get_group_policy", "GroupName"),
        ("role", "list_roles", "Roles", "RoleName", "Arn", "list_role_policies", "get_role_policy", "RoleName"),
    ]

    for identity_type, list_op, list_key, name_key, arn_key, inline_list_op, inline_get_op, kwarg_name in identity_sources:

        try:
            identity_paginator = client.get_paginator(list_op)
            identities = []

            for page in tqdm(identity_paginator.paginate(), desc=f"Scanning IAM {list_key}"):
                identities.extend(page.get(list_key, []))

        except (ClientError, BotoCoreError) as e:
            status, evidence = classify_error(e)
            counters["skipped"] += 1
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": status,
                "Evidence": evidence
            })
            continue

        for identity in identities:
            identity_name = identity.get(name_key, "N/A")
            identity_arn = identity.get(arn_key, "N/A")

            try:
                inline_paginator = client.get_paginator(inline_list_op)
                policy_names = []

                for page in inline_paginator.paginate(**{kwarg_name: identity_name}):
                    policy_names.extend(page.get("PolicyNames", []))

                for policy_name in policy_names:
                    try:
                        get_call = getattr(client, inline_get_op)
                        response = get_call(**{kwarg_name: identity_name, "PolicyName": policy_name})
                        document = response.get("PolicyDocument", {})

                        evaluate_inline_policy(
                            identity_type, identity_name, identity_arn, policy_name,
                            document, account_id, results, counters
                        )

                    except (ClientError, BotoCoreError) as e:
                        status, evidence = classify_error(e)
                        counters["total_checked"] += 1
                        counters["skipped"] += 1
                        results.append({
                            "Account": account_id,
                            "Region": "global",
                            "ResourceId": f"{identity_type}/{identity_name}/{policy_name}",
                            "ResourceArn": identity_arn,
                            "Status": status,
                            "Evidence": evidence
                        })

            except (ClientError, BotoCoreError) as e:
                status, evidence = classify_error(e)
                counters["skipped"] += 1
                results.append({
                    "Account": account_id,
                    "Region": "global",
                    "ResourceId": f"{identity_type}/{identity_name}",
                    "ResourceArn": identity_arn,
                    "Status": status,
                    "Evidence": evidence
                })

    return (
        results,
        counters["total_checked"],
        counters["compliant"],
        counters["non_compliant"],
        counters["skipped"],
        account_id
    )


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"iam_inline_policy_no_administrative_privileges_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        writer.writerows(results)

    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check whether inline IAM policies (on Users, Groups, Roles) allow '*:*' administrative privileges."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 52)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 52)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Generated   : {csv_file}")
    print("=" * 52 + "\n")


if __name__ == "__main__":
    main()
