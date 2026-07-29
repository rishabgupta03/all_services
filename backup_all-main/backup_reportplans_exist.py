#!/usr/bin/env python3
"""
Control: At Least One AWS Backup Report Plan Exists
This is an ACCOUNT-LEVEL existence control, same pattern as the
"at least one AWS Backup plan exists" control: the question is "does this
account have at least one AWS Backup Audit Manager report plan anywhere?"
- not whether each report plan is configured a certain way.

Report plans (created via AWS Backup Audit Manager) are regional, so this
script scans every enabled region and aggregates findings account-wide.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "At Least One AWS Backup Report Plan Exists"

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
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidParameterValueException": "Invalid parameter supplied",
        "ServiceUnavailableException": "AWS Backup service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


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
    report_plans_found = []  # (region, name, arn, description)

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("backup", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ReportPlanName": "N/A", "ReportPlanArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # List report plans in this region (paginated)
        try:
            paginator = client.get_paginator("list_report_plans")
            for page in paginator.paginate():
                for plan in page.get("ReportPlans", []):
                    report_plans_found.append((
                        region,
                        plan.get("ReportPlanName", "N/A"),
                        plan.get("ReportPlanArn", "N/A"),
                        plan.get("ReportPlanDescription", ""),
                    ))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ReportPlanName": "N/A", "ReportPlanArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list report plans - {classify_error(e)}",
            })
            continue

    # ---- Account-level rollup ----
    if report_plans_found:
        for region, name, arn, description in report_plans_found:
            total_checked += 1
            compliant += 1
            evidence = "Backup report plan exists in this region - satisfies account-level control"
            if description:
                evidence += f" (Description: {description})"
            results.append({
                "Region": region, "ReportPlanName": name, "ReportPlanArn": arn,
                "Status": "COMPLIANT", "Evidence": evidence,
            })
    else:
        total_checked += 1
        non_compliant += 1
        results.append({
            "Region": "ALL_REGIONS", "ReportPlanName": "N/A", "ReportPlanArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": "No AWS Backup report plan found in any enabled region for this account",
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"backup_report_plan_exists_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ReportPlanName", "ReportPlanArn", "Status", "Evidence"]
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
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()