#!/usr/bin/env python3
"""
Control   : AWS WAF Classic Global Rule Group has At Least One Rule
Service   : AWS WAF Classic (Global / waf, used with CloudFront)
Scope     : Global - WAF Classic "global" scope is a single-region API,
            only reachable via the us-east-1 endpoint. No region looping.

Background:
  - A WAF Classic Rule Group is a reusable bundle of Rules, attached to one
    or more Web ACLs. get_rule_group() only returns the group's metadata
    (RuleGroupId, Name, MetricName) - it does NOT return the member rules.
  - The member rules ("activated rules") must be fetched separately via
    list_activated_rules_in_rule_group(RuleGroupId=...).
  - An empty Rule Group (0 activated rules) provides zero actual protection
    even though it may be correctly attached to a Web ACL - it is a silent
    no-op and a common misconfiguration (e.g. all rules were removed during
    cleanup but the group itself was never deleted from the Web ACL).

Logic:
  - Rule Group has 1+ activated rules -> COMPLIANT
  - Rule Group has 0 activated rules  -> NON_COMPLIANT
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "AWS WAF Classic Global Rule Group has At Least One Rule"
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
        "WAFNonexistentItemException": "Rule group not found (may have been deleted mid-scan)",
        "WAFInternalErrorException": "AWS WAF internal error - retry later",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS - retry later",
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
        rule_groups = list_all(client, "list_rule_groups", "RuleGroups")
    except ClientError as e:
        print(f"ERROR: Unable to list WAF Classic rule groups - {classify_client_error(e)}")
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nRule Groups Found: {len(rule_groups)}\n")

    for rg_summary in tqdm(rule_groups, desc="Checking Rule Groups"):
        rule_group_id = rg_summary.get("RuleGroupId", "N/A")
        rule_group_name = rg_summary.get("Name", "N/A")
        total_checked += 1
        resource_arn = f"arn:aws:waf::{account_id}:rulegroup/{rule_group_id}"

        try:
            activated_rules = list_all(
                client,
                "list_activated_rules_in_rule_group",
                "ActivatedRules",
                RuleGroupId=rule_group_id,
            )

            if activated_rules:
                compliant += 1
                results.append({
                    "RuleGroupId": rule_group_id,
                    "RuleGroupName": rule_group_name,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": f"Rule group contains {len(activated_rules)} activated rule(s)",
                })
            else:
                non_compliant += 1
                results.append({
                    "RuleGroupId": rule_group_id,
                    "RuleGroupName": rule_group_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "Rule group has no activated rules - provides no protection (silent no-op)",
                })

        except ClientError as e:
            skipped += 1
            results.append({
                "RuleGroupId": rule_group_id,
                "RuleGroupName": rule_group_name,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"waf_classic_rule_group_check_{account_id}.csv"
    fieldnames = ["Account", "RuleGroupId", "RuleGroupName", "ResourceArn", "Status", "Evidence"]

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