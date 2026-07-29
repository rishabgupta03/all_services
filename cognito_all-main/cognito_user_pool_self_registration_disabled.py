#!/usr/bin/env python3
"""
Control: Amazon Cognito User Pool Has Self-Registration Disabled
------------------------------------------------------------------------
Cognito is a REGIONAL service - scanned across every opted-in region.

Self-registration is controlled by
UserPool.AdminCreateUserConfig.AllowAdminCreateUserOnly, returned by
describe_user_pool. The field name is inverted from what the control
name suggests:

  AllowAdminCreateUserOnly == True  -> only an admin can create users,
                                        i.e. self sign-up IS disabled
  AllowAdminCreateUserOnly == False -> public self sign-up is allowed
  missing                           -> self sign-up allowed by default
                                        (Cognito's out-of-the-box
                                        behavior when this block is
                                        absent)

Compliant     -> AllowAdminCreateUserOnly == True
Non-compliant -> False or missing
Skipped       -> API call itself failed (access denied, throttling, etc.)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Amazon Cognito User Pool Has Self-Registration Disabled"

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


def evaluate_pool(pool_details: dict):
    """
    Returns (status, evidence) based on
    AdminCreateUserConfig.AllowAdminCreateUserOnly from a single
    describe_user_pool response's UserPool block.
    """
    admin_create_config = pool_details.get("AdminCreateUserConfig", {}) or {}
    admin_only = admin_create_config.get("AllowAdminCreateUserOnly")

    if admin_only is True:
        return (
            "COMPLIANT",
            "AllowAdminCreateUserOnly is True - self-registration is disabled"
        )

    if admin_only is False:
        return (
            "NON_COMPLIANT",
            "AllowAdminCreateUserOnly is False - public self-registration is allowed"
        )

    return (
        "NON_COMPLIANT",
        "AllowAdminCreateUserOnly not set - AdminCreateUserConfig block "
        "missing, self-registration allowed by default"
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
    filename = f"cognito_self_registration_disabled_{account_id}.csv"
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