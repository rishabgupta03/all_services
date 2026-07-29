#!/usr/bin/env python3
"""
Control ID   : iam_policy_cloudshell_admin_not_attached
Title        : No IAM users, groups, or roles have the
               AWSCloudShellFullAccess policy attached

Description  : AWSCloudShellFullAccess grants a CloudShell session full
               access to upload/download files, which can be used to
               move data in or out of the account outside normal
               logging/DLP controls. This control fails if ANY user,
               group, or role in the account has this AWS managed policy
               attached.

Implementation note: instead of looping every user/group/role and
checking their attached policies (expensive, many API calls), this uses
list_entities_for_policy against the single managed policy ARN, which
returns every principal it's attached to directly. This is a genuine
account-level check, hence the single-row result - same pattern as
iam_check_saml_providers_sts.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError

CONTROL_ID = "iam_policy_cloudshell_admin_not_attached"
CONTROL_TITLE = "No IAM users, groups, or roles have the AWSCloudShellFullAccess policy attached"
CLOUDSHELL_POLICY_ARN = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"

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


def get_attached_principals(iam, policy_arn):
    """Returns dict of {users: [...], groups: [...], roles: [...]} names."""
    users, groups, roles = [], [], []
    paginator = iam.get_paginator("list_entities_for_policy")
    for page in paginator.paginate(PolicyArn=policy_arn):
        users.extend(u["UserName"] for u in page.get("PolicyUsers", []))
        groups.extend(g["GroupName"] for g in page.get("PolicyGroups", []))
        roles.extend(r["RoleName"] for r in page.get("PolicyRoles", []))
    return users, groups, roles


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam")

    results = []

    try:
        users, groups, roles = get_attached_principals(iam, CLOUDSHELL_POLICY_ARN)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "NoSuchEntity":
            # Managed policy doesn't exist in this partition (e.g. some
            # GovCloud/China regions don't ship CloudShell) - nothing to
            # evaluate, so this is a clean skip rather than a failure.
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": "N/A",
                "ResourceArn": CLOUDSHELL_POLICY_ARN,
                "Status": "SKIPPED",
                "Evidence": "AWSCloudShellFullAccess managed policy does not exist in this partition",
            })
            return results, 0, 0, 0, 1

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": CLOUDSHELL_POLICY_ARN,
            "Status": "SKIPPED",
            "Evidence": f"Could not check policy attachments - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    attached = [f"user:{u}" for u in users] + [f"group:{g}" for g in groups] + [f"role:{r}" for r in roles]

    if attached:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": f"{len(attached)} principal(s)",
            "ResourceArn": CLOUDSHELL_POLICY_ARN,
            "Status": "NON_COMPLIANT",
            "Evidence": f"AWSCloudShellFullAccess attached to: {', '.join(attached)}",
        })
        return results, 1, 0, 1, 0

    results.append({
        "Account": account_id,
        "Region": "global",
        "ResourceId": account_id,
        "ResourceArn": CLOUDSHELL_POLICY_ARN,
        "Status": "COMPLIANT",
        "Evidence": "AWSCloudShellFullAccess is not attached to any user, group, or role",
    })
    return results, 1, 1, 0, 0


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
    overall = "COMPLIANT" if non_compliant == 0 and skipped == 0 else "NON_COMPLIANT"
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
