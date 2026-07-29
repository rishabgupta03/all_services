#!/usr/bin/env python3
"""
Control      : Amazon Bedrock API key is not expired
Compliance   : A Bedrock API key (IAM service-specific credential for
               bedrock.amazonaws.com) is NON_COMPLIANT when its Status == 'Expired'.
               Keys with Status == 'Active' and a future ExpirationDate, or Active
               with no ExpirationDate, are COMPLIANT.
               Keys with Status == 'Inactive' are SKIPPED (already disabled, not
               actively usable, treated as low-risk by this control).
               Users with no Bedrock API keys are excluded entirely (not in scope).
Notes        : IAM is a global service - no per-region loop required.
               ExpirationDate is only present on keys created with CredentialAgeDays.
               AWS automatically sets Status to 'Expired' once that date passes.
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError


CONTROL_NAME = "Amazon Bedrock API Key - Not Expired"
BEDROCK_SERVICE = "bedrock.amazonaws.com"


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


def format_date(dt):
    """Format a datetime object to a readable UTC string, or 'N/A' if None."""
    if dt is None:
        return "N/A"
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_key(cred, user_arn):
    """
    Evaluate a single Bedrock API key (service-specific credential).
    Returns a result row dict.

    Status values:
      Active   -> COMPLIANT (key is usable and not yet expired)
      Expired  -> NON_COMPLIANT (past its ExpirationDate, should be rotated/removed)
      Inactive -> SKIPPED (already disabled, not evaluated by this control)
    """
    username = cred.get("UserName", "N/A")
    cred_id = cred.get("ServiceSpecificCredentialId", "N/A")
    status = cred.get("Status", "Unknown")
    create_date = cred.get("CreateDate")
    expiry_date = cred.get("ExpirationDate")
    resource_id = f"{username} (key: {cred_id})"

    if status == "Active":
        expiry_info = (
            f"expires {format_date(expiry_date)}" if expiry_date
            else "no expiration date set"
        )
        return {
            "Region": "global", "ResourceType": "BedrockAPIKey",
            "ResourceId": resource_id, "ResourceArn": user_arn,
            "Status": "COMPLIANT",
            "Evidence": (
                f"Key is Active and not expired - created {format_date(create_date)}, "
                f"{expiry_info}"
            )
        }

    if status == "Expired":
        return {
            "Region": "global", "ResourceType": "BedrockAPIKey",
            "ResourceId": resource_id, "ResourceArn": user_arn,
            "Status": "NON_COMPLIANT",
            "Evidence": (
                f"Key Status is 'Expired' - created {format_date(create_date)}, "
                f"expired {format_date(expiry_date)}. "
                f"Key should be rotated or deleted."
            )
        }

    # Inactive (or any unexpected status)
    return {
        "Region": "global", "ResourceType": "BedrockAPIKey",
        "ResourceId": resource_id, "ResourceArn": user_arn,
        "Status": "SKIPPED",
        "Evidence": (
            f"Key Status is '{status}' - already disabled, "
            f"not evaluated by this control (low risk)"
        )
    }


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

    # Enumerate all IAM users (IAM is global, no region loop needed)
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
                UserName=username,
                ServiceName=BEDROCK_SERVICE
            )["ServiceSpecificCredentials"]
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": "global", "ResourceType": "IAMUser",
                "ResourceId": username, "ResourceArn": user_arn,
                "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        # User has no Bedrock API keys — not in scope for this control
        if not creds:
            continue

        for cred in creds:
            row = evaluate_key(cred, user_arn)
            total_checked += 1
            if row["Status"] == "COMPLIANT":
                compliant += 1
            elif row["Status"] == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1
            results.append(row)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"bedrock_apikey_expiry_{account_id}_{timestamp}.csv"
    fieldnames = [
        "Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"
    ]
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

    print("\nIAM is a global service - scanning all IAM users for Bedrock API keys\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id
    )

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