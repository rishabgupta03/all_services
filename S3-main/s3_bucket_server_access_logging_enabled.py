#!/usr/bin/env python3
"""
Control     : S3 Bucket Has Server Access Logging Enabled
Description : Lists all S3 buckets in the account via list_buckets (a
              single global call) then checks each bucket's logging
              configuration via get_bucket_logging.

              LoggingEnabled present in response → COMPLIANT
              LoggingEnabled absent              → NON_COMPLIANT

              When enabled, S3 server access logging records detailed
              records for requests made to the bucket, including the
              requester, bucket name, request time, request action,
              response status, and error code.

              S3 is a global service - no region loop is performed.
              get_bucket_location is called once per bucket to populate
              the Region column in the CSV with the bucket's actual
              region. Buckets in us-east-1 return None from
              get_bucket_location and are normalised to "us-east-1".

              Cross-account or restricted buckets where get_bucket_logging
              returns access denied are marked SKIPPED with a clear note.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "S3 Bucket Has Server Access Logging Enabled"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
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
def explain_error(e, action=""):
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def get_bucket_region(s3_client, bucket):
    """
    Returns the AWS region the bucket is located in.
    get_bucket_location returns None for us-east-1 - normalised here.
    Returns "unknown" if the location call fails.
    """
    try:
        location = s3_client.get_bucket_location(Bucket=bucket)
        return location.get("LocationConstraint") or "us-east-1"
    except (ClientError, BotoCoreError):
        return "unknown"


def logging_status(s3_client, bucket):
    """
    Returns (status: str, evidence: str) by checking get_bucket_logging.

    LoggingEnabled present → COMPLIANT (includes target bucket and prefix)
    LoggingEnabled absent  → NON_COMPLIANT
    """
    response       = s3_client.get_bucket_logging(Bucket=bucket)
    logging_config = response.get("LoggingEnabled")

    if logging_config:
        target_bucket = logging_config.get("TargetBucket", "unknown")
        target_prefix = logging_config.get("TargetPrefix", "")
        prefix_str    = f" (prefix: '{target_prefix}')" if target_prefix else ""
        return (
            "COMPLIANT",
            f"Server access logging enabled - logs delivered to "
            f"'{target_bucket}'{prefix_str}",
        )

    return (
        "NON_COMPLIANT",
        "Server access logging is not enabled - requests to this "
        "bucket are not being logged",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    # S3 is global - single client, no region loop
    s3 = session.client("s3", region_name="us-east-1")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        skipped += 1
        results.append({
            "Region": "global", "ResourceId": "N/A", "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": explain_error(e, "s3:ListBuckets"),
        })
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nTotal buckets found : {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Evaluating buckets"):
        bucket_name = bucket.get("Name", "N/A")
        bucket_arn  = f"arn:aws:s3:::{bucket_name}"
        region      = get_bucket_region(s3, bucket_name)

        try:
            status, evidence = logging_status(s3, bucket_name)
            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

        except ClientError as e:
            skipped += 1
            status   = "SKIPPED"
            evidence = explain_error(e, "s3:GetBucketLogging")

        except BotoCoreError as e:
            skipped += 1
            status   = "SKIPPED"
            evidence = explain_error(e, "s3:GetBucketLogging")

        results.append({
            "Region":      region,
            "ResourceId":  bucket_name,
            "ResourceArn": bucket_arn,
            "Status":      status,
            "Evidence":    evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"s3_bucket_server_access_logging_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
            ],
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
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO S3 BUCKETS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
