#!/usr/bin/env python3
"""
Control: Amazon Cognito User Pool Is Associated With a WAF Web ACL
------------------------------------------------------------------------
Cognito is a REGIONAL service - scanned across every opted-in region.

Unlike every prior Cognito control in this suite, the answer here does
NOT come from the Cognito API at all. Cognito user pools support
REGIONAL WAF Web ACL association (same mechanism as ALBs, API Gateway,
AppSync - not the global/CloudFront WAF scope), and that association is
only visible through WAFv2:

    wafv2.get_web_acl_for_resource(ResourceArn=<user_pool_arn>)

This call must be made in the SAME region as the pool. It does not raise
an exception when nothing is associated - it simply returns WebACL=None
in the response, so "not associated" and "API failure" are two distinct
code paths and must be handled separately.

Compliant     -> get_web_acl_for_resource returns a non-null WebACL
Non-compliant -> WebACL is None (no Web ACL associated)
Skipped       -> the WAFv2 API call itself failed (access denied,
                  throttling, etc.)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Amazon Cognito User Pool Is Associated With a WAF Web ACL"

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
        "WAFNonexistentItemException": "No WAF association found for this resource",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
        "ResourceNotFoundException": "Resource not found (may have been deleted mid-scan)",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def evaluate_waf_association(wafv2_client, pool_arn: str):
    """
    Returns (status, evidence) based on wafv2.get_web_acl_for_resource
    for a single Cognito user pool ARN.

    WAFNonexistentItemException is treated as "no association" (some
    API versions raise it instead of returning WebACL=None) rather than
    a real failure - everything else is a genuine SKIPPED case.
    """
    try:
        response = wafv2_client.get_web_acl_for_resource(ResourceArn=pool_arn)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        if code == "WAFNonexistentItemException":
            return "NON_COMPLIANT", "No WAF Web ACL associated with this user pool"
        return "SKIPPED", classify_error(e)

    web_acl = response.get("WebACL")

    if web_acl:
        acl_name = web_acl.get("Name", "unknown")
        acl_id = web_acl.get("Id", "unknown")
        return (
            "COMPLIANT",
            f"Associated with WAF Web ACL '{acl_name}' (Id: {acl_id})"
        )

    return "NON_COMPLIANT", "No WAF Web ACL associated with this user pool"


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
            cognito_client = session.client("cognito-idp", region_name=region)
            wafv2_client = session.client("wafv2", region_name=region)
            pool_paginator = cognito_client.get_paginator("list_user_pools")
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

            status, evidence = evaluate_waf_association(wafv2_client, pool_arn)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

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
    filename = f"cognito_waf_association_{account_id}.csv"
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