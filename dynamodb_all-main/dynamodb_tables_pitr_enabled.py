#!/usr/bin/env python3
"""
Control: DynamoDB Table Has Point-In-Time Recovery (PITR) Enabled
Checks that every DynamoDB table has native Point-In-Time Recovery enabled,
allowing restore to any second in the trailing 35-day window.

Note: PITR is DynamoDB's own continuous-backup feature and is distinct from
AWS Backup plan coverage, which is a separate control.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "DynamoDB Table Point-In-Time Recovery (PITR) Enabled"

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
def classify_error(e: ClientError):
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied for the API call in this region",
        "UnrecognizedClientException": "Invalid credentials for this region",
        "ResourceNotFoundException": "Table not found (may have changed mid-scan)",
        "TableNotFoundException": "Table not found when querying continuous backups",
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
        "BackupNotFoundException": "No backup configuration found for this table",
    }
    return reasons.get(code, f"AWS error: {code}")


def evaluate_pitr(continuous_backups_desc):
    """
    Core control logic.
    Returns (status, evidence, pitr_status)
    """
    pitr_desc = continuous_backups_desc.get("PointInTimeRecoveryDescription", {})
    pitr_status = pitr_desc.get("PointInTimeRecoveryStatus", "DISABLED")

    if pitr_status == "ENABLED":
        earliest = pitr_desc.get("EarliestRestorableDateTime")
        latest = pitr_desc.get("LatestRestorableDateTime")
        evidence = "PITR is enabled"
        if earliest and latest:
            evidence += f" (restorable window: {earliest} to {latest})"
        return "COMPLIANT", evidence, pitr_status

    return "NON_COMPLIANT", f"PITR status is '{pitr_status}' - continuous backups not active", pitr_status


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
            ddb_client = session.client("dynamodb", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "TableName": "N/A",
                "TableArn": "N/A",
                "PITRStatus": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not create client: {e}",
            })
            continue

        try:
            paginator = ddb_client.get_paginator("list_tables")
            table_names = []
            for page in paginator.paginate():
                table_names.extend(page.get("TableNames", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "TableName": "N/A",
                "TableArn": "N/A",
                "PITRStatus": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not table_names:
            continue  # no DynamoDB tables in this region

        for table_name in table_names:
            total_checked += 1
            try:
                table_desc = ddb_client.describe_table(TableName=table_name)["Table"]
                table_arn = table_desc.get("TableArn", "N/A")
            except ClientError as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "TableName": table_name,
                    "TableArn": "N/A",
                    "PITRStatus": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })
                continue

            try:
                cb_resp = ddb_client.describe_continuous_backups(TableName=table_name)
                cb_desc = cb_resp.get("ContinuousBackupsDescription", {})
                status, evidence, pitr_status = evaluate_pitr(cb_desc)
            except ClientError as e:
                status = "SKIPPED"
                evidence = classify_error(e)
                pitr_status = "N/A"
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating PITR: {e}"
                pitr_status = "N/A"

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Account": account_id,
                "Region": region,
                "TableName": table_name,
                "TableArn": table_arn,
                "PITRStatus": pitr_status,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"dynamodb_pitr_control_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "TableName", "TableArn",
        "PITRStatus", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="DynamoDB Table Point-In-Time Recovery Control")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()