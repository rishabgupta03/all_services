#!/usr/bin/env python3
"""
Control: DynamoDB Table Is Encrypted at Rest with AWS KMS
Checks that every DynamoDB table has server-side encryption enabled
using AWS KMS (SSEType = KMS), not the default AWS-owned key (AES256).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "DynamoDB Table Encrypted at Rest with AWS KMS"
CSV_FILENAME_TEMPLATE = "dynamodb_table_kms_encryption_{account_id}.csv"
CSV_FIELDS = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]


# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    """Return a boto3 Session, optionally via role assumption."""
    if role_arn:
        base  = boto3.Session()
        sts   = base.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit-dynamodb-kms"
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
# REGIONS
# ==================================================

def get_regions(session):
    """Return all opted-in AWS regions."""
    ec2     = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def build_arn(account_id, region, table_name):
    return f"arn:aws:dynamodb:{region}:{account_id}:table/{table_name}"


def classify_error(error_code):
    """Map a ClientError code to a short, human-readable skip reason."""
    mapping = {
        "AccessDeniedException":       "Access denied",
        "AccessDenied":                "Access denied",
        "AuthFailure":                 "Auth failure",
        "UnrecognizedClientException": "Invalid credentials / unsupported region",
        "InvalidClientTokenId":        "Invalid credentials",
        "OptInRequired":               "Region not opted in",
        "UnsupportedRegion":           "DynamoDB not available in this region",
        "ResourceNotFoundException":   "Table not found",
        "Throttling":                  "Request throttled",
        "ThrottlingException":         "Request throttled",
        "RequestLimitExceeded":        "Request throttled",
    }
    return mapping.get(error_code, f"ClientError: {error_code}")


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            ddb       = session.client("dynamodb", region_name=region)
            paginator = ddb.get_paginator("list_tables")
        except Exception as e:
            skipped += 1
            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  "N/A",
                "ResourceArn": "N/A",
                "Status":      "SKIPPED",
                "Evidence":    f"Failed to create DynamoDB client: {e}",
            })
            continue

        table_names = []
        try:
            for page in paginator.paginate():
                table_names.extend(page.get("TableNames", []))
        except ClientError as e:
            code   = e.response["Error"]["Code"]
            reason = classify_error(code)
            skipped += 1
            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  "N/A",
                "ResourceArn": "N/A",
                "Status":      "SKIPPED",
                "Evidence":    f"Could not list DynamoDB tables — {reason}",
            })
            continue

        for table_name in tqdm(table_names, desc=f"  {region}", unit="table", leave=False):
            arn = build_arn(account_id, region, table_name)
            total_checked += 1

            try:
                detail  = ddb.describe_table(TableName=table_name)
                table   = detail.get("Table", {})
                sse     = table.get("SSEDescription", {})
                # SSEType = "KMS"  → customer-managed or AWS-managed KMS key  → COMPLIANT
                # SSEType = "AES256" or missing → AWS-owned key (not KMS)     → NON_COMPLIANT
                sse_status  = sse.get("Status", "")
                sse_type    = sse.get("SSEType", "")
                kms_key_arn = sse.get("KMSMasterKeyArn", "")

                if sse_status == "ENABLED" and sse_type == "KMS":
                    status   = "COMPLIANT"
                    evidence = (
                        f"SSE enabled with KMS (SSEType=KMS). "
                        f"KMS Key: {kms_key_arn if kms_key_arn else 'AWS-managed KMS key'}"
                    )
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    if not sse_status or sse_status == "DISABLED":
                        evidence = (
                            "SSEDescription is absent or disabled — "
                            "table uses the default AWS-owned AES256 key, not KMS"
                        )
                    else:
                        evidence = (
                            f"SSEType is '{sse_type}' (Status: '{sse_status}') — "
                            "table is not encrypted with an AWS KMS key"
                        )
                    non_compliant += 1

            except ClientError as e:
                code     = e.response["Error"]["Code"]
                reason   = classify_error(code)
                status   = "SKIPPED"
                evidence = f"Could not describe table — {reason}"
                skipped += 1

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  table_name,
                "ResourceArn": arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = CSV_FILENAME_TEMPLATE.format(account_id=account_id)
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description=f"AWS Control: {CONTROL_NAME}"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for auditing")
    args = parser.parse_args()

    try:
        session    = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"[ERROR] Authentication failed: {e}", file=sys.stderr)
        sys.exit(1)

    regions = get_regions(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"  Regions to scan: {len(regions)}")
    print()

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print()
    print("=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Generated  : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
