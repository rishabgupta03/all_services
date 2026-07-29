#!/usr/bin/env python3

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "Attached AWS-Managed IAM Policy Does Not Allow '*:*' Administrative Privileges"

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
# Every attached AWS-managed policy is evaluated once for the account.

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
            return "SKIPPED", "Policy or policy version no longer exists"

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


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):

    account_id = get_account_id(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    client = session.client("iam")

    try:
        paginator = client.get_paginator("list_policies")
        policies = []

        for page in tqdm(
            paginator.paginate(Scope="AWS", OnlyAttached=True),
            desc="Scanning AWS-Managed Policies"
        ):
            policies.extend(page.get("Policies", []))

    except (ClientError, BotoCoreError) as e:
        status, evidence = classify_error(e)
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": status,
            "Evidence": evidence
        })
        return results, 0, 0, 0, 1, account_id

    for policy in policies:

        policy_name = policy.get("PolicyName", "N/A")
        policy_arn = policy.get("Arn", "N/A")
        default_version = policy.get("DefaultVersionId")

        total_checked += 1

        try:
            version = client.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=default_version
            )["PolicyVersion"]

            document = version.get("Document", {})

            if document_allows_admin(document):
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Policy grants '*' action on '*' resource with no condition (administrative access)"
            else:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Policy does not grant unrestricted '*:*' administrative access"

        except (ClientError, BotoCoreError) as e:
            status, evidence = classify_error(e)
            skipped += 1

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": policy_name,
            "ResourceArn": policy_arn,
            "Status": status,
            "Evidence": evidence
        })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"iam_aws_attached_policy_no_administrative_privileges_{account_id}.csv"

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
        description="Check whether attached AWS-managed IAM policies allow '*:*' administrative privileges."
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
