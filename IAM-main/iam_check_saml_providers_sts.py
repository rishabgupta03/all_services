#!/usr/bin/env python3
"""
Control ID   : iam_check_saml_providers_sts
Title        : IAM SAML provider exists in the account

Description  : Checks whether at least one SAML identity provider is
               configured in IAM, which is what allows federated (SSO)
               access via AWS STS instead of long-lived IAM user
               credentials.

Important - this is a genuine account-level existence check, not a
per-resource one, so there is no per-user/per-role loop here. The result
is a single row: COMPLIANT if 1+ SAML providers exist, NON_COMPLIANT if
none do. This mirrors the same account-level pattern used in
iam_securityaudit_role_created, just without needing to evaluate
individual roles first.

Note: IAM is a global service. There is no region loop here on purpose.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError

CONTROL_ID = "iam_check_saml_providers_sts"
CONTROL_TITLE = "IAM SAML provider exists in the account"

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
        providers = iam.list_saml_providers()["SAMLProviderList"]
    except ClientError as e:
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not list SAML providers - {classify_client_error(e)}",
        })
        return results, 0, 0, 0, 1

    if providers:
        arns = [p["Arn"] for p in providers]
        results.append({
            "Account": account_id,
            "Region": "global",
            "ResourceId": f"{len(arns)} SAML provider(s)",
            "ResourceArn": ", ".join(arns),
            "Status": "COMPLIANT",
            "Evidence": f"SAML provider(s) found: {', '.join(arns)}",
        })
        return results, 1, 1, 0, 0

    results.append({
        "Account": account_id,
        "Region": "global",
        "ResourceId": account_id,
        "ResourceArn": "N/A",
        "Status": "NON_COMPLIANT",
        "Evidence": "No SAML providers configured in this account",
    })
    return results, 1, 0, 1, 0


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
