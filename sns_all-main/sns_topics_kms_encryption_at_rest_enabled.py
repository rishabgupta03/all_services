#!/usr/bin/env python3
"""
Control: SNS Topic Is Encrypted At Rest With KMS
Checks every SNS topic in every enabled region for server-side encryption
via a KMS key (the "KmsMasterKeyId" attribute). A topic is compliant only
if that attribute is set to a non-empty, valid-looking KMS key id/alias/ARN.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SNS Topic Is Encrypted At Rest With KMS"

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


def evaluate_encryption(kms_key_id):
    """
    Returns (status, evidence) based on the topic's KmsMasterKeyId attribute.
    Empty/missing means SNS-managed default (no SSE) -> non-compliant.
    """
    if kms_key_id and kms_key_id.strip():
        return "COMPLIANT", f"Topic is encrypted with KMS key: {kms_key_id}"
    return "NON_COMPLIANT", "No KmsMasterKeyId set - topic is not encrypted at rest with KMS (default SNS storage)"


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
                "Region": region, "TopicArn": "N/A", "KmsMasterKeyId": "N/A",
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
                "Region": region, "TopicArn": "N/A", "KmsMasterKeyId": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list topics - {classify_error(e)}",
            })
            continue

        if not topics:
            continue

        for topic in topics:
            topic_arn = topic.get("TopicArn")
            total_checked += 1

            # 2. Get topic attributes
            try:
                attrs = client.get_topic_attributes(TopicArn=topic_arn).get("Attributes", {})
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "TopicArn": topic_arn, "KmsMasterKeyId": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": f"Could not fetch topic attributes - {classify_error(e)}",
                })
                continue

            kms_key_id = attrs.get("KmsMasterKeyId", "")
            status, evidence = evaluate_encryption(kms_key_id)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "TopicArn": topic_arn,
                "KmsMasterKeyId": kms_key_id if kms_key_id else "None",
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sns_topic_kms_encryption_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "TopicArn", "KmsMasterKeyId", "Status", "Evidence"]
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