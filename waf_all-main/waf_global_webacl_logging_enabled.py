#!/usr/bin/env python3
"""
Control   : AWS WAF Classic Global Web ACL has Logging Enabled
Service   : AWS WAF Classic (Global / waf, used with CloudFront)
Scope     : Global - WAF Classic "global" scope is a single-region API,
            only reachable via the us-east-1 endpoint. No region looping.

Background:
  - WAF Classic logging configuration is NOT a field on the Web ACL object
    itself (list_web_acls / get_web_acl do not expose it).
  - It must be queried separately via get_logging_configuration(ResourceArn=...)
    using the Web ACL's full ARN.
  - If logging was never configured for a Web ACL, this call does not return
    an empty result - it raises WAFNonexistentItemException. That exception
    is therefore the actual "not compliant" signal, not an error to skip on.

Logic:
  - get_logging_configuration succeeds with LogDestinationConfigs present
        -> COMPLIANT
  - get_logging_configuration raises WAFNonexistentItemException
        -> NON_COMPLIANT (logging never configured)
  - Any other ClientError (access denied, throttling, etc.)
        -> SKIPPED
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "AWS WAF Classic Global Web ACL has Logging Enabled"
WAF_CLASSIC_GLOBAL_REGION = "us-east-1"  # WAF Classic Global API is only available here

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
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "WAFInternalErrorException": "AWS WAF internal error - retry later",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "WAFInvalidParameterException": "Invalid Web ACL ARN supplied to WAF",
    }
    return reasons.get(code, f"AWS error ({code})")


def list_all(client, paginator_name, list_key, **kwargs):
    """Generic paginated list helper - returns a flat list of items."""
    items = []
    paginator = client.get_paginator(paginator_name)
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(list_key, []))
    return items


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

    client = session.client("waf", region_name=WAF_CLASSIC_GLOBAL_REGION)

    try:
        web_acls = list_all(client, "list_web_acls", "WebACLs")
    except ClientError as e:
        print(f"ERROR: Unable to list WAF Classic web ACLs - {classify_client_error(e)}")
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nWeb ACLs Found: {len(web_acls)}\n")

    for acl_summary in tqdm(web_acls, desc="Checking Web ACLs"):
        web_acl_id = acl_summary.get("WebACLId", "N/A")
        web_acl_name = acl_summary.get("Name", "N/A")
        total_checked += 1
        resource_arn = f"arn:aws:waf::{account_id}:webacl/{web_acl_id}"

        try:
            log_config = client.get_logging_configuration(ResourceArn=resource_arn)
            destinations = log_config.get("LoggingConfiguration", {}).get("LogDestinationConfigs", [])

            if destinations:
                compliant += 1
                results.append({
                    "WebACLId": web_acl_id,
                    "WebACLName": web_acl_name,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": f"Logging enabled, destination(s): {', '.join(destinations)}",
                })
            else:
                non_compliant += 1
                results.append({
                    "WebACLId": web_acl_id,
                    "WebACLName": web_acl_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "Logging configuration exists but has no log destinations",
                })

        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "WAFNonexistentItemException":
                non_compliant += 1
                results.append({
                    "WebACLId": web_acl_id,
                    "WebACLName": web_acl_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "No logging configuration found - logging has never been enabled for this Web ACL",
                })
            else:
                skipped += 1
                results.append({
                    "WebACLId": web_acl_id,
                    "WebACLName": web_acl_name,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_client_error(e),
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"waf_classic_webacl_logging_check_{account_id}.csv"
    fieldnames = ["Account", "WebACLId", "WebACLName", "ResourceArn", "Status", "Evidence"]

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

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()