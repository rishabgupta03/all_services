#!/usr/bin/env python3
"""
Control: SNS Subscription Uses an HTTPS Endpoint
Checks every SNS topic subscription in every enabled region. Only
subscriptions whose protocol is "http" or "https" are in scope for this
control (other protocols like email/sqs/lambda/application don't have an
"endpoint scheme" to evaluate, so they are marked N/A/SKIPPED).
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SNS Subscription Uses an HTTPS Endpoint"

# Protocols this control actually applies to
IN_SCOPE_PROTOCOLS = {"http", "https"}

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
        "NotFound": "Resource not found (may have been deleted mid-scan)",
        "InvalidParameter": "Invalid parameter supplied",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_subscription(protocol, endpoint):
    """
    Returns (status, evidence) for a single subscription.
    Only http/https protocols are in scope for this control.
    """
    protocol = (protocol or "").lower()

    if protocol not in IN_SCOPE_PROTOCOLS:
        return "SKIPPED", f"Protocol '{protocol}' is not an HTTP(S) endpoint - control not applicable"

    if protocol == "https":
        return "COMPLIANT", f"Subscription endpoint uses HTTPS ({endpoint})"

    # protocol == "http"
    return "NON_COMPLIANT", f"Subscription endpoint uses insecure HTTP ({endpoint})"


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
                "Region": region, "TopicArn": "N/A", "SubscriptionArn": "N/A",
                "Protocol": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e),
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
                "Region": region, "TopicArn": "N/A", "SubscriptionArn": "N/A",
                "Protocol": "N/A", "Status": "SKIPPED",
                "Evidence": f"Could not list topics - {classify_error(e)}",
            })
            continue

        if not topics:
            continue

        for topic in topics:
            topic_arn = topic.get("TopicArn")

            # 2. List subscriptions for this topic (paginated)
            try:
                subscriptions = []
                sub_paginator = client.get_paginator("list_subscriptions_by_topic")
                for page in sub_paginator.paginate(TopicArn=topic_arn):
                    subscriptions.extend(page.get("Subscriptions", []))
            except ClientError as e:
                total_checked += 1
                skipped += 1
                results.append({
                    "Region": region, "TopicArn": topic_arn, "SubscriptionArn": "N/A",
                    "Protocol": "N/A", "Status": "SKIPPED",
                    "Evidence": f"Could not list subscriptions - {classify_error(e)}",
                })
                continue

            if not subscriptions:
                continue

            for sub in subscriptions:
                sub_arn = sub.get("SubscriptionArn", "N/A")
                protocol = sub.get("Protocol", "")
                endpoint = sub.get("Endpoint", "N/A")

                total_checked += 1

                # PendingConfirmation subscriptions have no real ARN yet - treat as skipped
                if sub_arn == "PendingConfirmation":
                    skipped += 1
                    results.append({
                        "Region": region, "TopicArn": topic_arn, "SubscriptionArn": sub_arn,
                        "Protocol": protocol, "Status": "SKIPPED",
                        "Evidence": "Subscription is pending confirmation - cannot be evaluated yet",
                    })
                    continue

                status, evidence = evaluate_subscription(protocol, endpoint)

                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1

                results.append({
                    "Region": region, "TopicArn": topic_arn, "SubscriptionArn": sub_arn,
                    "Protocol": protocol, "Status": status, "Evidence": evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sns_subscription_https_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "TopicArn", "SubscriptionArn", "Protocol", "Status", "Evidence"]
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