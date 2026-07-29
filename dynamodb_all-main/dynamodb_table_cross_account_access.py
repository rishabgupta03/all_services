#!/usr/bin/env python3
"""
Control: DynamoDB Table Resource-Based Policy - No Cross-Account Access
Checks that the resource-based policy attached to each DynamoDB table does
NOT grant access to any AWS Principal outside the table's own account
(including wildcard "*" principals).

A table with NO resource-based policy attached is COMPLIANT by definition
(no resource policy means no cross-account grant exists at the resource level).
"""

import boto3
import argparse
import csv
import json
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "DynamoDB Resource Policy - No Cross-Account Access"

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
        "PolicyNotFoundException": "No resource-based policy attached to this table",
    }
    return reasons.get(code, f"AWS error: {code}")


def extract_principal_accounts(principal):
    """
    Normalize a policy Statement's Principal field into a set of account IDs
    (or the literal string "*" for wildcard principals).
    Handles: "*", {"AWS": "*"}, {"AWS": "arn:aws:iam::123:root"},
             {"AWS": ["arn1", "arn2"]}, {"AWS": "123456789012"}
    """
    accounts = set()

    if principal == "*":
        accounts.add("*")
        return accounts

    if isinstance(principal, dict):
        aws_principals = principal.get("AWS", [])
        if isinstance(aws_principals, str):
            aws_principals = [aws_principals]
        for p in aws_principals:
            if p == "*":
                accounts.add("*")
            elif p.startswith("arn:aws:iam::"):
                # arn:aws:iam::123456789012:root  or  :user/xyz  or  :role/xyz
                parts = p.split(":")
                if len(parts) > 4:
                    accounts.add(parts[4])
            elif p.isdigit():
                accounts.add(p)
            else:
                accounts.add(p)  # unrecognized format, keep as-is for evidence

    return accounts


def evaluate_resource_policy(policy_json, own_account_id):
    """
    Core control logic.
    Returns (status, evidence)
    """
    try:
        policy = json.loads(policy_json)
    except (TypeError, ValueError):
        return "SKIPPED", "Resource policy could not be parsed as valid JSON"

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    foreign_accounts = set()
    has_wildcard = False

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        principal_accounts = extract_principal_accounts(stmt.get("Principal", {}))
        for acct in principal_accounts:
            if acct == "*":
                has_wildcard = True
            elif acct != own_account_id:
                foreign_accounts.add(acct)

    if has_wildcard:
        return (
            "NON_COMPLIANT",
            "Policy grants access to wildcard Principal (\"*\") - allows any AWS account",
        )

    if foreign_accounts:
        return (
            "NON_COMPLIANT",
            f"Policy grants access to foreign account(s): {', '.join(sorted(foreign_accounts))}",
        )

    return "COMPLIANT", "Resource policy only grants access within the table's own account"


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
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })
                continue

            try:
                policy_resp = ddb_client.get_resource_policy(ResourceArn=table_arn)
                policy_json = policy_resp.get("Policy")
                status, evidence = evaluate_resource_policy(policy_json, account_id)
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "")
                if code == "PolicyNotFoundException":
                    # No resource policy attached -> no cross-account grant possible
                    status = "COMPLIANT"
                    evidence = "No resource-based policy attached to this table"
                else:
                    status = "SKIPPED"
                    evidence = classify_error(e)
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating resource policy: {e}"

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
    filename = f"dynamodb_resource_policy_cross_account_control_{account_id}.csv"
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
    parser = argparse.ArgumentParser(
        description="DynamoDB Resource Policy - No Cross-Account Access Control"
    )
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