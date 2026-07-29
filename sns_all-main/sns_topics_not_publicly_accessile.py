#!/usr/bin/env python3
"""
Control: SNS Topic Is Not Publicly Accessible
Checks every SNS topic in every enabled region by reading its access
policy (the "Policy" attribute) and flagging any statement that grants
Allow access to a wildcard ("*") principal without a restricting
Condition (e.g. aws:SourceOwner, aws:SourceArn, aws:SourceAccount).
"""

import boto3
import argparse
import csv
import json
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SNS Topic Is Not Publicly Accessible"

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
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "Throttling": "Request throttled by AWS",
        "NotFound": "Topic not found (may have been deleted mid-scan)",
        "InvalidParameter": "Invalid parameter supplied",
    }
    return mapping.get(code, f"Error: {code}")


def has_wildcard_principal(principal):
    """Detects Principal: '*' or Principal: {'AWS': '*'} (string or list form)."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_val = principal.get("AWS")
        if aws_val == "*":
            return True
        if isinstance(aws_val, list) and "*" in aws_val:
            return True
    return False


def has_restricting_condition(condition):
    """
    A Condition block is considered 'restricting' for public-access purposes
    if it scopes the statement to a specific account/ARN, e.g.:
    aws:SourceOwner, aws:SourceAccount, aws:SourceArn, aws:PrincipalOrgID.
    A Condition with none of those keys does NOT meaningfully restrict
    public access and is treated as non-restricting.
    """
    if not condition or not isinstance(condition, dict):
        return False

    restricting_keys = {"aws:sourceowner", "aws:sourceaccount", "aws:sourcearn", "aws:principalorgid"}
    for operator_block in condition.values():
        if not isinstance(operator_block, dict):
            continue
        for key in operator_block.keys():
            if key.lower() in restricting_keys:
                return True
    return False


def evaluate_topic_policy(policy_doc):
    """
    Returns (is_public, reason) for a topic's access policy document.
    """
    try:
        statements = policy_doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue

            if not has_wildcard_principal(stmt.get("Principal")):
                continue

            if has_restricting_condition(stmt.get("Condition")):
                continue

            sid = stmt.get("Sid", "unnamed statement")
            return True, f"Statement '{sid}' allows '*' principal without a restricting Condition"

        return False, "No statement grants public ('*') access without a restricting Condition"
    except Exception:
        return False, "Unable to parse policy statements - treated as non-public"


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
            client = session.client("sns", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "TopicArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List topics (paginated)
        try:
            topics = []
            paginator = client.get_paginator("list_topics")
            for page in paginator.paginate():
                topics.extend(page.get("Topics", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "TopicArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list topics - {classify_error(e)}",
            })
            continue

        if not topics:
            continue

        for topic in topics:
            topic_arn = topic.get("TopicArn")
            total_checked += 1

            # 2. Get topic attributes (contains the access Policy)
            try:
                attrs = client.get_topic_attributes(TopicArn=topic_arn).get("Attributes", {})
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "TopicArn": topic_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not fetch topic attributes - {classify_error(e)}",
                })
                continue

            policy_str = attrs.get("Policy", "")

            if not policy_str:
                # No access policy at all -> only the default SNS account-level
                # permissions apply, which are not public.
                compliant += 1
                results.append({
                    "Region": region, "TopicArn": topic_arn,
                    "Status": "COMPLIANT", "Evidence": "No access policy attached - default (non-public) permissions apply",
                })
                continue

            try:
                policy_doc = json.loads(policy_str)
            except (TypeError, ValueError):
                skipped += 1
                results.append({
                    "Region": region, "TopicArn": topic_arn,
                    "Status": "SKIPPED", "Evidence": "Could not parse topic access policy JSON",
                })
                continue

            is_public, reason = evaluate_topic_policy(policy_doc)

            if is_public:
                non_compliant += 1
                status = "NON_COMPLIANT"
            else:
                compliant += 1
                status = "COMPLIANT"

            results.append({
                "Region": region, "TopicArn": topic_arn,
                "Status": status, "Evidence": reason,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sns_topic_not_public_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "TopicArn", "Status", "Evidence"]
        )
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

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()