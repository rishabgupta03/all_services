#!/usr/bin/env python3
"""
Control: S3 bucket has event notifications enabled.
get_bucket_notification_configuration returns up to four possible
configuration types (TopicConfigurations/SNS, QueueConfigurations/SQS,
LambdaFunctionConfigurations, EventBridgeConfiguration). Unlike the
encryption check, this API does not raise an error for "no notifications
configured" - it simply returns an empty response, so this is a
presence-based check rather than exception-based.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "S3 Bucket Has Event Notifications Enabled"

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
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "NoSuchBucket": "Bucket no longer exists (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def resolve_bucket_region(session, bucket_name):
    s3_us_east_1 = session.client("s3", region_name="us-east-1")
    location = s3_us_east_1.get_bucket_location(Bucket=bucket_name).get("LocationConstraint")
    if not location:
        return "us-east-1"
    if location == "EU":
        return "eu-west-1"
    return location


def evaluate_bucket_notifications(s3_client, bucket_name):
    """Return (status, evidence) for one bucket's event notification config."""
    resp = s3_client.get_bucket_notification_configuration(Bucket=bucket_name)

    configured = []
    if resp.get("TopicConfigurations"):
        configured.append(f"SNS ({len(resp['TopicConfigurations'])} topic config(s))")
    if resp.get("QueueConfigurations"):
        configured.append(f"SQS ({len(resp['QueueConfigurations'])} queue config(s))")
    if resp.get("LambdaFunctionConfigurations"):
        configured.append(f"Lambda ({len(resp['LambdaFunctionConfigurations'])} function config(s))")
    if resp.get("EventBridgeConfiguration"):
        configured.append("EventBridge")

    if configured:
        return "COMPLIANT", f"Event notifications configured via: {', '.join(configured)}"

    return "NON_COMPLIANT", "No event notifications configured (no SNS, SQS, Lambda, or EventBridge destinations)"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    try:
        s3_global = session.client("s3", region_name="us-east-1")
        buckets = s3_global.list_buckets().get("Buckets", [])
    except ClientError as e:
        _, reason = classify_error(e)
        results.append({"Region": "N/A", "BucketName": "N/A", "Status": "SKIPPED", "Evidence": f"Could not list buckets: {reason}"})
        return results, 0, 0, 0, 1
    except NoCredentialsError:
        results.append({"Region": "N/A", "BucketName": "N/A", "Status": "SKIPPED", "Evidence": "No valid credentials available"})
        return results, 0, 0, 0, 1

    print(f"\nBuckets to Scan: {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Scanning Buckets"):
        bucket_name = bucket.get("Name", "N/A")
        total_checked += 1
        region = "N/A"

        try:
            region = resolve_bucket_region(session, bucket_name)
            s3 = session.client("s3", region_name=region)
            status, evidence = evaluate_bucket_notifications(s3, bucket_name)
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1
        except ClientError as e:
            _, reason = classify_error(e)
            status = "SKIPPED"
            evidence = f"Could not evaluate bucket notifications: {reason}"
            skipped += 1
        except Exception as e:
            status = "SKIPPED"
            evidence = f"Could not evaluate bucket: {e}"
            skipped += 1

        results.append({"Region": region, "BucketName": bucket_name, "Status": status, "Evidence": evidence})

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"s3_event_notifications_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "BucketName", "Status", "Evidence"])
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()