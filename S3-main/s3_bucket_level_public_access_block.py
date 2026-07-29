#!/usr/bin/env python3
"""
Control: S3 bucket has Block Public Access with IgnorePublicAcls and
RestrictPublicBuckets enabled, at either the bucket level or the account
level.

Scope note: this control, as specified, only checks these two flags - it
does not evaluate BlockPublicAcls/BlockPublicPolicy, nor actual bucket ACL
or policy content. That is a narrower check than a full "is this bucket
publicly accessible" audit; it is called out in the evidence for every row
so it is not mistaken for one.

Account-level PAB is checked once (via s3control) and cached, since it is
the same for every bucket in the account. AWS enforces the more restrictive
of the account-level and bucket-level settings, so satisfying either one is
sufficient for COMPLIANT.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "S3 Bucket Has IgnorePublicAcls And RestrictPublicBuckets Enabled"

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


def get_account_level_pab(session, account_id):
    """Return {IgnorePublicAcls, RestrictPublicBuckets} at the account level,
    defaulting both to False if no configuration exists."""
    try:
        s3control = session.client("s3control", region_name="us-east-1")
        resp = s3control.get_public_access_block(AccountId=account_id)
        config = resp.get("PublicAccessBlockConfiguration", {})
        return {
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
        }
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return {"IgnorePublicAcls": False, "RestrictPublicBuckets": False}
        raise


def get_bucket_level_pab(s3_client, bucket_name):
    """Return {IgnorePublicAcls, RestrictPublicBuckets} at the bucket level,
    defaulting both to False if no configuration exists."""
    try:
        resp = s3_client.get_public_access_block(Bucket=bucket_name)
        config = resp.get("PublicAccessBlockConfiguration", {})
        return {
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
        }
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return {"IgnorePublicAcls": False, "RestrictPublicBuckets": False}
        raise


def evaluate_bucket(bucket_pab, account_pab):
    """Return (status, evidence) for one bucket given its own PAB and the
    (cached) account-level PAB."""
    bucket_ok = bucket_pab["IgnorePublicAcls"] and bucket_pab["RestrictPublicBuckets"]
    account_ok = account_pab["IgnorePublicAcls"] and account_pab["RestrictPublicBuckets"]

    scope_note = "(scope: only IgnorePublicAcls + RestrictPublicBuckets are checked, not BlockPublicAcls/BlockPublicPolicy or ACL/policy content)"

    if bucket_ok or account_ok:
        via = []
        if bucket_ok:
            via.append("bucket-level PAB")
        if account_ok:
            via.append("account-level PAB")
        return "COMPLIANT", f"IgnorePublicAcls and RestrictPublicBuckets both enabled via {' and '.join(via)} {scope_note}"

    return "NON_COMPLIANT", (
        f"IgnorePublicAcls/RestrictPublicBuckets not both enabled at bucket level "
        f"(IgnorePublicAcls={bucket_pab['IgnorePublicAcls']}, RestrictPublicBuckets={bucket_pab['RestrictPublicBuckets']}) "
        f"or account level (IgnorePublicAcls={account_pab['IgnorePublicAcls']}, RestrictPublicBuckets={account_pab['RestrictPublicBuckets']}) "
        f"{scope_note}"
    )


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

    try:
        account_pab = get_account_level_pab(session, account_id)
    except ClientError as e:
        _, reason = classify_error(e)
        results.append({"Region": "N/A", "BucketName": "N/A", "Status": "SKIPPED", "Evidence": f"Could not fetch account-level Block Public Access config: {reason}"})
        return results, 0, 0, 0, 1

    print(f"\nBuckets to Scan: {len(buckets)}")
    print(f"Account-level PAB: IgnorePublicAcls={account_pab['IgnorePublicAcls']}, RestrictPublicBuckets={account_pab['RestrictPublicBuckets']}\n")

    for bucket in tqdm(buckets, desc="Scanning Buckets"):
        bucket_name = bucket.get("Name", "N/A")
        total_checked += 1
        region = "N/A"

        try:
            region = resolve_bucket_region(session, bucket_name)
            s3 = session.client("s3", region_name=region)
            bucket_pab = get_bucket_level_pab(s3, bucket_name)
            status, evidence = evaluate_bucket(bucket_pab, account_pab)
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1
        except ClientError as e:
            _, reason = classify_error(e)
            status = "SKIPPED"
            evidence = f"Could not evaluate bucket Block Public Access: {reason}"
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
    filename = f"s3_ignore_acls_restrict_buckets_{account_id}_{timestamp}.csv"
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