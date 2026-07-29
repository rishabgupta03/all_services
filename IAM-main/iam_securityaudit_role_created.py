#!/usr/bin/env python3
"""
Control ID   : iam_securityaudit_role_created
Title        : At least one IAM role has the SecurityAudit AWS managed
               policy attached

Description  : At least one role in the account should have
               arn:aws:iam::aws:policy/SecurityAudit attached, so
               auditors/security tooling can assume it for read-only
               review access.

Important - this control is account-level, not per-resource, so its
overall status logic is intentionally different from a typical
per-resource control:
  - every role is still listed/evaluated individually for evidence
  - but OVERALL status = COMPLIANT if compliant_count >= 1
    (NOT "non_compliant == 0", since most roles in any account will
    never have SecurityAudit attached - that alone doesn't mean fail)

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_securityaudit_role_created"
CONTROL_TITLE = "At least one IAM role has the SecurityAudit AWS managed policy attached"
SECURITYAUDIT_POLICY_ARN = "arn:aws:iam::aws:policy/SecurityAudit"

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


def role_has_securityaudit(iam, role_name):
    """
    Checks whether SecurityAudit is attached to a role.
    Returns (has_policy: bool, evidence: str).
    """
    attached = iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]
    if any(p["PolicyArn"] == SECURITYAUDIT_POLICY_ARN for p in attached):
        return True, "SecurityAudit managed policy is attached"
    return False, "SecurityAudit managed policy not attached"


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
        roles = []
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            roles.extend(page["Roles"])
    except ClientError as e:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list IAM roles - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    for role in tqdm(roles, desc="Checking IAM roles"):
        role_name = role["RoleName"]
        role_arn = role["Arn"]
        total_checked += 1

        try:
            has_policy, evidence = role_has_securityaudit(iam, role_name)
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": role_name,
                "ResourceArn": role_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            continue

        status = "COMPLIANT" if has_policy else "NON_COMPLIANT"
        compliant += status == "COMPLIANT"
        non_compliant += status == "NON_COMPLIANT"

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": role_name,
            "ResourceArn": role_arn,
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

    # Account-level check: COMPLIANT if at least one role carries the
    # policy - this deliberately does NOT require non_compliant == 0.
    overall = "COMPLIANT" if compliant >= 1 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}  (COMPLIANT if >=1 role has SecurityAudit)")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
