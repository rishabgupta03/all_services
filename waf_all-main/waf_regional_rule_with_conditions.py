#!/usr/bin/env python3
"""
Control   : AWS WAF Classic Regional Rule has At Least One Condition
Service   : AWS WAF Classic Regional (waf-regional, used with ALB / API Gateway)
Scope     : Regional - unlike WAF Classic Global (single us-east-1 endpoint),
            WAF Classic Regional rules genuinely exist per-region and must be
            scanned across all opted-in regions.

Background:
  - In WAF Classic, a "condition" is called a Predicate (e.g. IPSet match,
    SQL injection match, XSS match, size constraint, geo match, regex match).
  - A Rule with zero Predicates matches EVERY request unconditionally - if
    that rule's action is BLOCK/COUNT in a Web ACL, it has no discriminating
    logic at all, which is almost always a misconfiguration.
  - WAF Classic Regional has two rule types that both rely on Predicates:
        1. Regular Rules        -> list_rules / get_rule        -> "Predicates"
        2. Rate-Based Rules     -> list_rate_based_rules / get_rate_based_rule
                                    -> "MatchPredicates"
    Both are evaluated by this script under one control, per region.

Logic:
  - Rule has 1+ predicates -> COMPLIANT
  - Rule has 0 predicates  -> NON_COMPLIANT
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "AWS WAF Classic Regional Rule has At Least One Condition"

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
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "WAFNonexistentItemException": "Rule not found (may have been deleted mid-scan)",
        "WAFInternalErrorException": "AWS WAF internal error - retry later",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "OptInRequired": "Region not opted-in / service not subscribed",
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
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("waf-regional", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            evidence = classify_client_error(e) if isinstance(e, ClientError) else "Region endpoint unreachable"
            results.append({
                "Region": region,
                "RuleType": "N/A",
                "RuleId": "N/A",
                "RuleName": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence,
            })
            continue

        # ---- Regular Rules ----
        try:
            rules = list_all(client, "list_rules", "Rules")
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "RuleType": "Regular",
                "RuleId": "N/A",
                "RuleName": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            rules = []

        # ---- Rate-Based Rules ----
        try:
            rate_rules = list_all(client, "list_rate_based_rules", "Rules")
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "RuleType": "RateBased",
                "RuleId": "N/A",
                "RuleName": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            rate_rules = []

        # ---- Evaluate Regular Rules ----
        for rule_summary in rules:
            rule_id = rule_summary.get("RuleId", "N/A")
            rule_name = rule_summary.get("Name", "N/A")
            total_checked += 1
            resource_arn = f"arn:aws:waf-regional:{region}:{account_id}:rule/{rule_id}"

            try:
                detail = client.get_rule(RuleId=rule_id)
                predicates = detail.get("Rule", {}).get("Predicates", [])

                if predicates:
                    compliant += 1
                    results.append({
                        "Region": region,
                        "RuleType": "Regular",
                        "RuleId": rule_id,
                        "RuleName": rule_name,
                        "ResourceArn": resource_arn,
                        "Status": "COMPLIANT",
                        "Evidence": f"Rule has {len(predicates)} condition(s) configured",
                    })
                else:
                    non_compliant += 1
                    results.append({
                        "Region": region,
                        "RuleType": "Regular",
                        "RuleId": rule_id,
                        "RuleName": rule_name,
                        "ResourceArn": resource_arn,
                        "Status": "NON_COMPLIANT",
                        "Evidence": "Rule has no conditions (Predicates) - matches all requests unconditionally",
                    })

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "RuleType": "Regular",
                    "RuleId": rule_id,
                    "RuleName": rule_name,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_client_error(e),
                })

        # ---- Evaluate Rate-Based Rules ----
        for rule_summary in rate_rules:
            rule_id = rule_summary.get("RuleId", "N/A")
            rule_name = rule_summary.get("Name", "N/A")
            total_checked += 1
            resource_arn = f"arn:aws:waf-regional:{region}:{account_id}:ratebasedrule/{rule_id}"

            try:
                detail = client.get_rate_based_rule(RuleId=rule_id)
                predicates = detail.get("Rule", {}).get("MatchPredicates", [])

                if predicates:
                    compliant += 1
                    results.append({
                        "Region": region,
                        "RuleType": "RateBased",
                        "RuleId": rule_id,
                        "RuleName": rule_name,
                        "ResourceArn": resource_arn,
                        "Status": "COMPLIANT",
                        "Evidence": f"Rate-based rule has {len(predicates)} condition(s) configured",
                    })
                else:
                    non_compliant += 1
                    results.append({
                        "Region": region,
                        "RuleType": "RateBased",
                        "RuleId": rule_id,
                        "RuleName": rule_name,
                        "ResourceArn": resource_arn,
                        "Status": "NON_COMPLIANT",
                        "Evidence": "Rate-based rule has no conditions (MatchPredicates) - rate limit applies to all requests unconditionally",
                    })

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "RuleType": "RateBased",
                    "RuleId": rule_id,
                    "RuleName": rule_name,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_client_error(e),
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"waf_regional_rule_condition_check_{account_id}.csv"
    fieldnames = ["Account", "Region", "RuleType", "RuleId", "RuleName", "ResourceArn", "Status", "Evidence"]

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
    regions = get_regions(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)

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