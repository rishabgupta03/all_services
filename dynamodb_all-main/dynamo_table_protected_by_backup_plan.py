#!/usr/bin/env python3
"""
Control: DynamoDB Table Protected by a Backup Plan
Checks that every DynamoDB table is currently protected by an AWS Backup
plan, i.e. the table's ARN appears in AWS Backup's list of protected
resources (meaning a Backup Selection has actively assigned it to a plan).

Note: this checks AWS Backup plan coverage specifically, NOT DynamoDB's
native Point-In-Time Recovery (PITR) toggle, which is a separate feature
and a separate control.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "DynamoDB Table Protected by a Backup Plan"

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
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
        "ServiceUnavailableException": "AWS Backup service unavailable in this region",
        "InvalidParameterValueException": "Invalid parameter sent to AWS Backup API",
    }
    return reasons.get(code, f"AWS error: {code}")


def get_backup_protected_arns(backup_client):
    """
    Return the set of all resource ARNs currently protected by any AWS Backup
    plan in this region (manual NextToken pagination - list_protected_resources
    has no boto3 paginator).
    """
    protected_arns = set()
    next_token = None

    while True:
        kwargs = {"MaxResults": 100}
        if next_token:
            kwargs["NextToken"] = next_token

        response = backup_client.list_protected_resources(**kwargs)
        for resource in response.get("Results", []):
            arn = resource.get("ResourceArn")
            if arn:
                protected_arns.add(arn)

        next_token = response.get("NextToken")
        if not next_token:
            break

    return protected_arns


def evaluate_backup_protection(table_arn, protected_arns):
    """
    Core control logic.
    Returns (status, evidence)
    """
    if table_arn in protected_arns:
        return "COMPLIANT", "Table is protected by an active AWS Backup plan"

    return "NON_COMPLIANT", "Table is not protected by any AWS Backup plan"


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
            backup_client = session.client("backup", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "TableName": "N/A",
                "TableArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not create client(s): {e}",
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
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not table_names:
            continue  # no DynamoDB tables in this region

        # Fetch the protected-resource ARN set once per region, not per table.
        try:
            protected_arns = get_backup_protected_arns(backup_client)
            backup_lookup_failed = False
            backup_lookup_error = None
        except ClientError as e:
            protected_arns = set()
            backup_lookup_failed = True
            backup_lookup_error = classify_error(e)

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
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })
                continue

            if backup_lookup_failed:
                status = "SKIPPED"
                evidence = f"Could not retrieve AWS Backup protected resources: {backup_lookup_error}"
            else:
                try:
                    status, evidence = evaluate_backup_protection(table_arn, protected_arns)
                except Exception as e:
                    status = "SKIPPED"
                    evidence = f"Unexpected error evaluating backup protection: {e}"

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
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"dynamodb_backup_plan_protection_control_{account_id}.csv"
    fieldnames = ["Account", "Region", "TableName", "TableArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="DynamoDB Table Protected by a Backup Plan Control")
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