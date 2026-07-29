#!/usr/bin/env python3
"""
Control     : Amazon Bedrock model invocation logging is enabled
Description : For every Bedrock-supported region the account has enabled,
               checks whether model invocation logging (CloudWatch Logs
               and/or S3) is configured.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Bedrock Model Invocation Logging Enabled"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None) -> Session:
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


def get_account_id(session: Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session: Session) -> list:
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_bedrock_regions(session: Session) -> list:
    """
    Intersect the account's enabled regions with the regions boto3's own
    endpoint data says 'bedrock' exists in. No hardcoded region list, and
    we don't waste calls/timeouts on regions with no Bedrock endpoint.
    """
    enabled = set(get_regions(session))
    bedrock_supported = set(session.get_available_regions("bedrock"))
    return sorted(enabled & bedrock_supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e: Exception) -> str:
    """Short, human-readable reason for a skip. Keeps except blocks thin."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return "Access denied - missing bedrock:GetModelInvocationLoggingConfiguration permission"
        return f"AWS error: {code}"
    if isinstance(e, BotoCoreError):
        # Covers UnknownServiceError, EndpointConnectionError, NoRegionError, etc.
        # This is the class of error that was crashing the previous script.
        return f"Client/connection error: {e.__class__.__name__}"
    return f"Unexpected error: {e.__class__.__name__}: {e}"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    regions = get_bedrock_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)} (Bedrock-supported)\n")

    for region in tqdm(regions, desc="Scanning regions"):
        resource_id = "model-invocation-logging-configuration"
        resource_arn = f"arn:aws:bedrock:{region}:{account_id}:logging-configuration"

        try:
            bedrock = session.client("bedrock", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not create client - {explain_error(e)}",
            })
            continue

        try:
            response = bedrock.get_model_invocation_logging_configuration()
            logging_config = response.get("loggingConfig") or {}
            cw = logging_config.get("cloudWatchConfig")
            s3 = logging_config.get("s3Config")

            total_checked += 1
            if cw or s3:
                compliant += 1
                destinations = ", ".join(
                    name for name, present in (("CloudWatch Logs", cw), ("S3", s3)) if present
                )
                status = "COMPLIANT"
                evidence = f"Model invocation logging enabled - destination(s): {destinations}"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = "Model invocation logging is not configured in this region"

        except (ClientError, BotoCoreError) as e:
            skipped += 1
            status = "SKIPPED"
            evidence = explain_error(e)

        results.append({
            "Region": region,
            "ResourceId": resource_id,
            "ResourceArn": resource_arn,
            "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"bedrock_model_invocation_logging_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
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

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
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
