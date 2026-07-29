#!/usr/bin/env python3
"""
Control: Amazon Cognito User Pool Has a Password Policy With a Minimum
Length of 14 Characters or More
------------------------------------------------------------------------
Cognito is a REGIONAL service - scanned across every opted-in region.

Password policy is nested inside describe_user_pool's response, under
UserPool.Policies.PasswordPolicy.

MinimumLength (int, 6-99):
  - Unlike the boolean RequireLowercase/RequireUppercase/etc. flags,
    this is a numeric threshold - the control passes at >=14, not on
    presence/absence of the field.
  - missing -> not assumed to fall back to any AWS default; treated as
               NON_COMPLIANT since the requirement is not confirmed met

Compliant     -> Policies.PasswordPolicy.MinimumLength >= 14
Non-compliant -> MinimumLength < 14 or missing
Skipped       -> API call itself failed (access denied, throttling, etc.)

The rest of the password policy (uppercase/lowercase/number/symbol
requirements) is surfaced in Evidence for context only - it does not
affect the Status decision for this specific control.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = (
    "Amazon Cognito User Pool Has a Password Policy With a Minimum "
    "Length of 14 Characters or More"
)
MIN_LENGTH_THRESHOLD = 14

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
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError) -> str:
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "NotAuthorizedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
        "ResourceNotFoundException": "Resource not found (may have been deleted mid-scan)",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def describe_password_policy(policy: dict) -> str:
    """Best-effort summary of the full password policy. Informational only."""
    parts = []
    for flag, label in [
        ("RequireUppercase", "Uppercase"),
        ("RequireLowercase", "Lowercase"),
        ("RequireNumbers", "Numbers"),
        ("RequireSymbols", "Symbols"),
    ]:
        parts.append(f"{label}={'Yes' if policy.get(flag) else 'No'}")
    return ", ".join(parts)


def evaluate_pool(pool_details: dict):
    """
    Returns (status, evidence) based on
    Policies.PasswordPolicy.MinimumLength from a single
    describe_user_pool response's UserPool block.
    """
    policy = pool_details.get("Policies", {}).get("PasswordPolicy", {}) or {}
    min_length = policy.get("MinimumLength")
    other_settings = describe_password_policy(policy)

    if min_length is None:
        return (
            "NON_COMPLIANT",
            "MinimumLength not set - PasswordPolicy block missing or "
            "incomplete, requirement not confirmed met"
        )

    if min_length >= MIN_LENGTH_THRESHOLD:
        return (
            "COMPLIANT",
            f"MinimumLength is {min_length} (>= {MIN_LENGTH_THRESHOLD}) | "
            f"Other settings: {other_settings}"
        )

    return (
        "NON_COMPLIANT",
        f"MinimumLength is {min_length} (< {MIN_LENGTH_THRESHOLD}) | "
        f"Other settings: {other_settings}"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("cognito-idp", region_name=region)
            pool_paginator = client.get_paginator("list_user_pools")
            pools = []
            for page in pool_paginator.paginate(MaxResults=60):
                pools.extend(page.get("UserPools", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "UserPoolId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        for pool in pools:
            pool_id = pool.get("Id", "N/A")
            pool_arn = f"arn:aws:cognito-idp:{region}:{account_id}:userpool/{pool_id}"
            total_checked += 1

            try:
                details = client.describe_user_pool(UserPoolId=pool_id)["UserPool"]
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "UserPoolId": pool_id,
                    "ResourceArn": pool_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e)
                })
                continue

            status, evidence = evaluate_pool(details)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region,
                "UserPoolId": pool_id,
                "ResourceArn": pool_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"cognito_password_policy_min_length_{account_id}.csv"
    fieldnames = ["Account", "Region", "UserPoolId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "UserPoolId": row["UserPoolId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV report generated: {csv_file}\n")


if __name__ == "__main__":
    main()