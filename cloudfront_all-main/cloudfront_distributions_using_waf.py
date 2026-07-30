#!/usr/bin/env python3
"""
Control: CloudFront Distribution Uses an AWS WAF Web ACL
------------------------------------------------------------------------
CloudFront is a global service (single API endpoint - us-east-1).
WebACLId is a top-level field on the distribution summary itself
(list_distributions) - no secondary API call needed.

Compliant     -> WebACLId is a non-empty value (WAFv2 ARN or classic WAF ID)
Non-compliant -> WebACLId is an empty string (no WAF attached)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.config import Config
from botocore.exceptions import ClientError

CONTROL_NAME = "CloudFront Distribution Uses an AWS WAF Web ACL"
GLOBAL_REGION = "us-east-1"  # CloudFront API is only available here

# Adaptive retry mode automatically backs off and retries on throttling
# (429 / Throttling / TooManyRequestsException style errors) instead of
# failing the whole run on the first rate-limit hit.
BOTO_CONFIG = Config(
    retries={
        "max_attempts": 10,
        "mode": "adaptive"
    }
)

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts", config=BOTO_CONFIG)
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
    return session.client("sts", config=BOTO_CONFIG).get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
# CloudFront is global - single API endpoint. Kept as a no-op function so
# the script structure stays consistent with regional controls.
def get_regions(session):
    return [GLOBAL_REGION]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "Throttling": "Throttled by AWS API - skipped",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API (429) - skipped",
        "RequestLimitExceeded": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
    }
    return reasons.get(code, "Skipped due to error [" + code + "]")


def evaluate_waf_web_acl(dist):
    """
    Returns (status, evidence) based on the WebACLId field.
    """
    web_acl_id = dist.get("WebACLId", "")

    if web_acl_id:
        return "COMPLIANT", "WAF Web ACL attached: " + web_acl_id

    return "NON_COMPLIANT", "No WAF Web ACL attached to this distribution"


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

    client = session.client("cloudfront", region_name=GLOBAL_REGION, config=BOTO_CONFIG)

    try:
        paginator = client.get_paginator("list_distributions")
        distributions = []
        for page in paginator.paginate():
            items = page.get("DistributionList", {}).get("Items", [])
            distributions.extend(items)
    except ClientError as e:
        skipped += 1
        results.append({
            "Region": "global",
            "DistributionId": "N/A",
            "DistributionArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e)
        })
        return results, total_checked, compliant, non_compliant, skipped, account_id

    print("\nDistributions to Scan: " + str(len(distributions)) + "\n")

    for dist in tqdm(distributions, desc="Scanning CloudFront Distributions"):
        total_checked += 1
        dist_id = dist.get("Id", "N/A")
        dist_arn = dist.get("ARN", "N/A")

        status, evidence = evaluate_waf_web_acl(dist)

        if status == "COMPLIANT":
            compliant += 1
        else:
            non_compliant += 1

        results.append({
            "Region": "global",
            "DistributionId": dist_id,
            "DistributionArn": dist_arn,
            "Status": status,
            "Evidence": evidence
        })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = "cloudfront_waf_web_acl_" + account_id + ".csv"
    fieldnames = ["Account", "Region", "DistributionId", "DistributionArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "DistributionId": row["DistributionId"],
                "DistributionArn": row["DistributionArn"],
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
    print("CONTROL: " + CONTROL_NAME)
    print("ACCOUNT: " + account_id)
    print("=" * 60)
    print("Total Checked   : " + str(total_checked))
    print("Compliant       : " + str(compliant))
    print("Non-Compliant   : " + str(non_compliant))
    print("Skipped         : " + str(skipped))
    print("Overall Status  : " + overall_status)
    print("=" * 60)
    print("CSV report generated: " + csv_file + "\n")


if __name__ == "__main__":
    main()
