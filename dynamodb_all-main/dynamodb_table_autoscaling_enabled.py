#!/usr/bin/env python3
"""
Control: DynamoDB Table Capacity Mode Resilience
Checks that every DynamoDB table either:
  (a) uses On-Demand (PAY_PER_REQUEST) billing mode, OR
  (b) uses Provisioned billing mode WITH Application Auto Scaling
      enabled on BOTH Read Capacity Units and Write Capacity Units.
A provisioned table missing auto scaling on either dimension is NON_COMPLIANT.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "DynamoDB On-Demand or Auto Scaling Capacity Control"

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
        "ResourceNotFoundException": "Table or scaling target not found (may have changed mid-scan)",
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
        "LimitExceededException": "API limit exceeded while querying auto scaling",
    }
    return reasons.get(code, f"AWS error: {code}")


def get_autoscaling_dimensions(aas_client, table_name):
    """
    Query Application Auto Scaling for the dynamodb namespace and return which
    scalable dimensions (read/write) have a scaling target registered for this table.
    Returns (has_read_scaling: bool, has_write_scaling: bool)
    """
    resource_id = f"table/{table_name}"
    response = aas_client.describe_scalable_targets(
        ServiceNamespace="dynamodb",
        ResourceIds=[resource_id],
    )
    dimensions = {t["ScalableDimension"] for t in response.get("ScalableTargets", [])}
    has_read = "dynamodb:table:ReadCapacityUnits" in dimensions
    has_write = "dynamodb:table:WriteCapacityUnits" in dimensions
    return has_read, has_write


def evaluate_table(table_desc, aas_client):
    """
    Core control logic.
    Returns (status, evidence)
    """
    billing_mode = (
        table_desc.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
    )
    table_name = table_desc.get("TableName", "N/A")

    if billing_mode == "PAY_PER_REQUEST":
        return "COMPLIANT", "Table uses On-Demand (PAY_PER_REQUEST) billing mode"

    # Provisioned mode -> must have auto scaling on both read and write
    has_read, has_write = get_autoscaling_dimensions(aas_client, table_name)

    if has_read and has_write:
        return (
            "COMPLIANT",
            "Provisioned table has Auto Scaling enabled on both Read and Write capacity",
        )

    missing = []
    if not has_read:
        missing.append("Read")
    if not has_write:
        missing.append("Write")

    return (
        "NON_COMPLIANT",
        f"Provisioned table missing Auto Scaling on: {', '.join(missing)} capacity",
    )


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
            aas_client = session.client("application-autoscaling", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "TableName": "N/A",
                "TableArn": "N/A",
                "BillingMode": "N/A",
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
                "BillingMode": "N/A",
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
                billing_mode = (
                    table_desc.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
                )
                status, evidence = evaluate_table(table_desc, aas_client)
            except ClientError as e:
                status = "SKIPPED"
                evidence = classify_error(e)
                table_arn = "N/A"
                billing_mode = "N/A"
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating table: {e}"
                table_arn = "N/A"
                billing_mode = "N/A"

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
                "BillingMode": billing_mode,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"dynamodb_capacity_mode_control_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "TableName", "TableArn",
        "BillingMode", "Status", "Evidence",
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
    parser = argparse.ArgumentParser(description="DynamoDB On-Demand or Auto Scaling Capacity Control")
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