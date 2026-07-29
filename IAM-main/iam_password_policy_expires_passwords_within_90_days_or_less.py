#!/usr/bin/env python3
"""
Control ID   : iam_password_policy_expires_passwords_within_90_days_or_less
Title        : IAM account password policy enforces password expiration
               within 90 days or less

Description  : Checks the account's IAM password policy for the
               MaxPasswordAge setting. Unlike a "bigger is stricter"
               setting (e.g. reuse prevention), a SMALLER MaxPasswordAge
               is stricter here - passwords must expire within 90 days
               OR LESS. So this control passes only when MaxPasswordAge
               is set AND <= 90. If no password policy exists at all, AWS
               enforces no password expiration whatsoever, so that is
               treated as NON_COMPLIANT, not SKIPPED, since the
               requirement is genuinely unmet.

Important - this is an account-level setting check, not a per-resource
one, so there is no per-user/per-role loop here. Same single-row pattern
as the other iam_password_policy_* controls.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError

CONTROL_ID = "iam_password_policy_expires_passwords_within_90_days_or_less"
CONTROL_TITLE = "IAM account password policy enforces password expiration within 90 days or less"
MAX_ALLOWED_PASSWORD_AGE = 90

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


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam")

    results = []

    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as e:
        code = e.response["Error"]["Code"]

        if code == "NoSuchEntity":
            # No password policy configured at all - AWS enforces no
            # password expiration by default, so this genuinely fails.
            results.append({
                "Account": account_id,
                "Region": "global",
                "ResourceId": account_id,
                "ResourceArn": "N/A",
                "Status": "NON_COMPLIANT",
                "Evidence": "No account password policy configured "
                            "(no password expiration enforced by default)",
            })
            return results, 1, 0, 1, 0

        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not read password policy - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    max_age = policy.get("MaxPasswordAge")

    if max_age is None:
        status = "NON_COMPLIANT"
        evidence = "Password expiration (MaxPasswordAge) is not configured"
    elif max_age <= MAX_ALLOWED_PASSWORD_AGE:
        status = "COMPLIANT"
        evidence = f"Passwords expire after {max_age} days (within the {MAX_ALLOWED_PASSWORD_AGE}-day limit)"
    else:
        status = "NON_COMPLIANT"
        evidence = (
            f"Passwords expire after {max_age} days "
            f"(exceeds the {MAX_ALLOWED_PASSWORD_AGE}-day limit)"
        )

    results.append({
        "Account": account_id,
        "Region": "global",
        "ResourceId": account_id,
        "ResourceArn": "N/A",
        "Status": status,
        "Evidence": evidence,
    })

    compliant = 1 if status == "COMPLIANT" else 0
    non_compliant = 0 if status == "COMPLIANT" else 1
    return results, 1, compliant, non_compliant, 0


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
