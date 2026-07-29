#!/usr/bin/env python3
"""
Check ID : iam_root_credentials_management_enabled
Control  : AWS Organization has centralized root credentials management enabled

Logic
-----
This is an organization-level control, not a per-resource scan.

  - Must be run from (or with a role in) the Organizations management
    account, otherwise the feature is not visible.
  - Call iam:ListOrganizationsFeatures. If "RootCredentialsManagement"
    is in the enabled feature set -> COMPLIANT.
  - If the account is not part of an AWS Organization at all, or the
    caller lacks visibility into org features -> SKIPPED (not applicable
    / cannot be determined from this account).
  - Otherwise (org exists, feature not enabled) -> NON_COMPLIANT.

There is exactly one evaluated "resource": the Organization itself.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "AWS Organization has centralized root credentials management enabled"
CHECK_ID = "iam_root_credentials_management_enabled"
REQUIRED_FEATURE = "RootCredentialsManagement"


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
def classify_error(e):
    """Turn a ClientError into a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM/Organizations permissions",
        "AccessDeniedException": "Access denied - insufficient IAM/Organizations permissions",
        "AWSOrganizationsNotInUseException": "Account is not part of an AWS Organization",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "Throttling": "Request throttled by AWS - try again later",
    }
    return reasons.get(code, f"AWS error ({code})")


def get_organization_id(session):
    """Return the Organization ID, or None if not in an org / no access."""
    orgs = session.client("organizations", region_name="us-east-1")
    org = orgs.describe_organization()["Organization"]
    return org["Id"]


def get_enabled_org_features(session):
    """Return the set of enabled IAM organizations features."""
    iam = session.client("iam")
    features = set()
    paginator_available = hasattr(iam, "get_paginator")
    # list_organizations_features is not paginated in botocore; call directly.
    response = iam.list_organizations_features()
    features.update(response.get("EnabledFeatures", []))
    return features


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results = []
    total_checked = 1
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nScope: AWS Organization (single organization-level check)\n")

    try:
        org_id = get_organization_id(session)
    except ClientError as e:
        skipped += 1
        results.append({
            "Account": account_id,
            "Region": "Global",
            "ResourceId": "Organization",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, total_checked, compliant, non_compliant, skipped

    try:
        enabled_features = get_enabled_org_features(session)
    except ClientError as e:
        skipped += 1
        results.append({
            "Account": account_id,
            "Region": "Global",
            "ResourceId": org_id,
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": (
                "Could not read organization IAM features "
                f"(likely not the management account) - {classify_error(e)}"
            ),
        })
        return results, total_checked, compliant, non_compliant, skipped

    if REQUIRED_FEATURE in enabled_features:
        compliant += 1
        results.append({
            "Account": account_id,
            "Region": "Global",
            "ResourceId": org_id,
            "ResourceArn": "N/A",
            "Status": "COMPLIANT",
            "Evidence": "Centralized root credentials management is enabled for the organization",
        })
    else:
        non_compliant += 1
        results.append({
            "Account": account_id,
            "Region": "Global",
            "ResourceId": org_id,
            "ResourceArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": (
                "Organization exists but centralized root credentials management "
                f"is not enabled. Enabled features: {sorted(enabled_features) or 'none'}"
            ),
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"{CHECK_ID}_{account_id}.csv"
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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"[FATAL] Authentication failed: {e}")
        sys.exit(1)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    csv_file = write_csv(results, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")


if __name__ == "__main__":
    main()
