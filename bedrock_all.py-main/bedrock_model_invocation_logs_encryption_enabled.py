#!/usr/bin/env python3
"""
Control      : Amazon Bedrock model invocation logs are encrypted in the S3 bucket
               AND KMS-encrypted in the CloudWatch log group
Compliance   : A region is COMPLIANT only when ALL of the following are true:
                 1. Model invocation logging is configured with BOTH an S3 destination
                    AND a CloudWatch log group destination
                 2. The S3 bucket has server-side encryption with KMS (SSE-KMS) enabled
                    via its bucket encryption configuration
                 3. The CloudWatch log group has a KMS key associated (kmsKeyId present)
               Missing either destination = NON_COMPLIANT.
               Any KMS key (AWS-managed or CMK) satisfies the encryption requirement.
Notes        : KMS config is NOT stored on the Bedrock logging config object — it is
               looked up on the destination resources directly (S3 bucket encryption,
               CloudWatch log group kmsKeyId). One row is produced per region.
Scope        : All enabled regions (Bedrock logging config is per-region).
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = (
    "Bedrock Model Invocation Logs - KMS-Encrypted in S3 and CloudWatch"
)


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
            aws_session_token=creds["SessionToken"]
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
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    if isinstance(e, EndpointConnectionError):
        return f"RegionUnavailable: {str(e)}"
    return f"Error: {str(e)}"


def check_s3_kms_encryption(session, bucket_name):
    """
    Check whether the S3 bucket has SSE-KMS enabled.
    Returns (is_kms_encrypted: bool, key_id_or_reason: str).
    S3 is a global API — use us-east-1 client for bucket encryption lookup.
    """
    s3 = session.client("s3", region_name="us-east-1")
    try:
        resp = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = (
            resp.get("ServerSideEncryptionConfiguration", {})
                .get("Rules", [])
        )
        for rule in rules:
            sse = rule.get("ApplyServerSideEncryptionByDefault", {})
            algo = sse.get("SSEAlgorithm", "")
            if algo == "aws:kms":
                key_id = sse.get("KMSMasterKeyID", "AWS-managed key")
                return True, key_id
        return False, "Bucket encryption is not SSE-KMS (AES256 or none)"
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            return False, "No server-side encryption configuration on bucket"
        return False, classify_error(e)


def check_cloudwatch_kms_encryption(session, log_group_name, region):
    """
    Check whether the CloudWatch log group has a KMS key associated.
    Returns (is_kms_encrypted: bool, key_id_or_reason: str).
    """
    logs = session.client("logs", region_name=region)
    try:
        resp = logs.describe_log_groups(logGroupNamePrefix=log_group_name)
        for lg in resp.get("logGroups", []):
            if lg.get("logGroupName") == log_group_name:
                kms_key_id = lg.get("kmsKeyId")
                if kms_key_id:
                    return True, kms_key_id
                return False, "Log group has no KMS key associated (kmsKeyId absent)"
        return False, f"Log group '{log_group_name}' not found in CloudWatch"
    except ClientError as e:
        return False, classify_error(e)


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_region(session, bedrock_client, region, account_id):
    """
    Evaluate model invocation logging encryption for one region.
    Returns a single result row dict.
    """
    resource_id = f"ModelInvocationLogging/{region}"
    arn = f"arn:aws:bedrock:{region}:{account_id}:logging/model-invocations"

    # Fetch the logging config for this region
    try:
        resp = bedrock_client.get_model_invocation_logging_configuration()
        logging_config = resp.get("loggingConfig") or {}
    except ClientError as e:
        return {
            "Region": region, "ResourceType": "ModelInvocationLogging",
            "ResourceId": resource_id, "ResourceArn": arn,
            "Status": "SKIPPED", "Evidence": classify_error(e)
        }

    cw_config = logging_config.get("cloudWatchConfig") or {}
    s3_config = logging_config.get("s3Config") or {}
    log_group_name = cw_config.get("logGroupName", "").strip()
    bucket_name = s3_config.get("bucketName", "").strip()

    findings = []       # collect all NON_COMPLIANT reasons
    evidence_parts = [] # collect COMPLIANT confirmations

    # ---- Check 1: S3 destination ----
    if not bucket_name:
        findings.append("No S3 destination configured for model invocation logging")
    else:
        s3_ok, s3_detail = check_s3_kms_encryption(session, bucket_name)
        if s3_ok:
            evidence_parts.append(f"S3 bucket '{bucket_name}' encrypted with KMS key: {s3_detail}")
        else:
            findings.append(f"S3 bucket '{bucket_name}': {s3_detail}")

    # ---- Check 2: CloudWatch destination ----
    if not log_group_name:
        findings.append("No CloudWatch log group destination configured for model invocation logging")
    else:
        cw_ok, cw_detail = check_cloudwatch_kms_encryption(session, log_group_name, region)
        if cw_ok:
            evidence_parts.append(
                f"CloudWatch log group '{log_group_name}' "
                f"encrypted with KMS key: {cw_detail}"
            )
        else:
            findings.append(f"CloudWatch log group '{log_group_name}': {cw_detail}")

    if findings:
        return {
            "Region": region, "ResourceType": "ModelInvocationLogging",
            "ResourceId": resource_id, "ResourceArn": arn,
            "Status": "NON_COMPLIANT",
            "Evidence": "; ".join(findings)
        }

    return {
        "Region": region, "ResourceType": "ModelInvocationLogging",
        "ResourceId": resource_id, "ResourceArn": arn,
        "Status": "COMPLIANT",
        "Evidence": "; ".join(evidence_parts)
    }


# ==================================================
# DRIVER
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            bedrock_client = session.client("bedrock", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "ModelInvocationLogging",
                "ResourceId": f"ModelInvocationLogging/{region}", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        row = evaluate_region(session, bedrock_client, region, account_id)
        total_checked += 1
        if row["Status"] == "COMPLIANT":
            compliant += 1
        elif row["Status"] == "NON_COMPLIANT":
            non_compliant += 1
        else:
            skipped += 1
        results.append(row)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"bedrock_invocation_logging_encryption_{account_id}_{timestamp}.csv"
    fieldnames = [
        "Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"
    ]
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()