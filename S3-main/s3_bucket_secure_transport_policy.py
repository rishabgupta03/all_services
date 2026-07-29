#!/usr/bin/env python3
"""
Control: S3 Bucket Policy Denies Requests Over Insecure Transport
Checks every S3 bucket in the account to verify its resource policy
contains at least one Deny statement that blocks requests when
aws:SecureTransport is false (i.e. HTTP, not HTTPS).

The compliant pattern (any variation of this is accepted):
  {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::bucket", "arn:aws:s3:::bucket/*"],
    "Condition": { "Bool": { "aws:SecureTransport": "false" } }
  }

A bucket is NON_COMPLIANT if:
  - It has no bucket policy at all, OR
  - Its policy has no Deny statement with the aws:SecureTransport: false condition.

S3 is a global service but buckets have a home region. This script uses a
single global list_buckets call, then builds a regional client per bucket
for policy retrieval, following the standard region-enumeration pattern.
"""

import boto3
import argparse
import csv
import json
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "S3 Bucket Policy Denies Requests Over Insecure Transport"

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
        "NoSuchBucketPolicy": "Bucket has no policy attached",
        "NoSuchBucket": "Bucket not found (may have been deleted mid-scan)",
        "IllegalLocationConstraintException": "Illegal location constraint",
        "ThrottlingException": "Request throttled by AWS",
    }
    return mapping.get(code, f"Error: {code}")


def get_bucket_region(s3_client, bucket_name):
    """
    Returns the region string for a bucket.
    AWS returns None for us-east-1 (the default region), so we normalise.
    """
    try:
        resp = s3_client.get_bucket_location(Bucket=bucket_name)
        region = resp.get("LocationConstraint")
        return region if region else "us-east-1"
    except ClientError:
        return None


def has_secure_transport_deny(policy_doc):
    """
    Returns (is_compliant, reason).
    Looks for at least one Deny statement whose Condition enforces
    aws:SecureTransport == false (written as "false" or False).
    Accepts any Action and any Principal - the key is the Deny + condition.
    """
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Deny":
            continue

        condition = stmt.get("Condition", {})
        if not isinstance(condition, dict):
            continue

        # aws:SecureTransport appears under Bool operator
        # Accept both "Bool" and "StringEquals" (some teams use StringEquals)
        for operator, condition_block in condition.items():
            if not isinstance(condition_block, dict):
                continue
            for key, value in condition_block.items():
                if key.lower() != "aws:securetransport":
                    continue
                # Value may be boolean False, string "false", or list ["false"]
                normalised = value if not isinstance(value, list) else value[0]
                if str(normalised).lower() == "false":
                    sid = stmt.get("Sid", "unnamed statement")
                    return True, f"Statement '{sid}' denies requests when aws:SecureTransport is false"

    return False, "No Deny statement with aws:SecureTransport=false condition found"


def evaluate_bucket_policy(policy_str):
    """
    Returns (status, evidence) for a bucket's policy string.
    """
    try:
        policy_doc = json.loads(policy_str)
    except (TypeError, ValueError):
        return "SKIPPED", "Could not parse bucket policy JSON"

    is_compliant, reason = has_secure_transport_deny(policy_doc)

    if is_compliant:
        return "COMPLIANT", reason

    return "NON_COMPLIANT", reason


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    enabled_regions = set(get_regions(session))

    # S3 bucket list is global - one call enumerates all buckets
    global_s3 = session.client("s3", region_name="us-east-1")

    try:
        all_buckets = global_s3.list_buckets().get("Buckets", [])
    except ClientError as e:
        print(f"FATAL: Could not list S3 buckets - {classify_error(e)}")
        return [], 0, 0, 0, 0

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nTotal Buckets Found: {len(all_buckets)}\n")

    # Regional client cache to avoid creating a new client for every bucket
    regional_clients = {}

    for bucket in tqdm(all_buckets, desc="Scanning Buckets"):
        bucket_name = bucket.get("Name")
        bucket_arn = f"arn:aws:s3:::{bucket_name}"
        total_checked += 1

        # 1. Determine bucket region
        bucket_region = get_bucket_region(global_s3, bucket_name)

        if bucket_region is None:
            skipped += 1
            results.append({
                "Region": "UNKNOWN", "BucketName": bucket_name, "BucketArn": bucket_arn,
                "Status": "SKIPPED", "Evidence": "Could not determine bucket region",
            })
            continue

        # Only evaluate buckets in opted-in regions
        if bucket_region not in enabled_regions:
            skipped += 1
            results.append({
                "Region": bucket_region, "BucketName": bucket_name, "BucketArn": bucket_arn,
                "Status": "SKIPPED", "Evidence": f"Bucket region '{bucket_region}' is not an enabled region for this account",
            })
            continue

        # 2. Get a regional client (cached)
        if bucket_region not in regional_clients:
            regional_clients[bucket_region] = session.client("s3", region_name=bucket_region)
        s3 = regional_clients[bucket_region]

        # 3. Get bucket policy
        try:
            policy_str = s3.get_bucket_policy(Bucket=bucket_name).get("Policy", "")
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "NoSuchBucketPolicy":
                # No policy at all = no deny statement = non-compliant
                non_compliant += 1
                results.append({
                    "Region": bucket_region, "BucketName": bucket_name, "BucketArn": bucket_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "No bucket policy attached - insecure transport (HTTP) is not explicitly denied",
                })
            else:
                skipped += 1
                results.append({
                    "Region": bucket_region, "BucketName": bucket_name, "BucketArn": bucket_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not retrieve bucket policy - {classify_error(e)}",
                })
            continue

        status, evidence = evaluate_bucket_policy(policy_str)

        if status == "COMPLIANT":
            compliant += 1
        elif status == "NON_COMPLIANT":
            non_compliant += 1
        else:
            skipped += 1

        results.append({
            "Region": bucket_region, "BucketName": bucket_name, "BucketArn": bucket_arn,
            "Status": status, "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"s3_bucket_deny_insecure_transport_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "BucketName", "BucketArn", "Status", "Evidence"]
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