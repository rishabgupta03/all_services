#!/usr/bin/env python3
"""
Control: Athena Workgroup Has CloudWatch Logging Enabled
Checks every Athena workgroup in every enabled region for the
"PublishCloudWatchMetricsEnabled" flag on its Configuration.

IMPORTANT NOTE ON TERMINOLOGY (flagged for reviewer):
Athena workgroups do NOT have a "CloudWatch Logs" setting (i.e. there is no
log group Athena writes query text/events to per workgroup). The only
CloudWatch-related, workgroup-level setting Athena's API exposes is
"PublishCloudWatchMetricsEnabled", which controls whether Athena publishes
query execution METRICS (engine execution time, data scanned, etc.) to
CloudWatch Metrics for that workgroup. This script checks that flag, since
it is the actual API field this control name maps to. If your control
intent is actually about query-level audit logging, that is captured via
CloudTrail (data events / management events for athena.amazonaws.com), not
a per-workgroup Athena setting - let your team know if that is what is
actually needed, since it would require a different script (CloudTrail-based).
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Athena Workgroup Has CloudWatch Logging Enabled"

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
        "InvalidRequestException": "Invalid request - workgroup may be malformed",
        "ResourceNotFoundException": "Workgroup not found (may have been deleted mid-scan)",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_workgroup(configuration):
    """
    Returns (status, evidence) based on PublishCloudWatchMetricsEnabled.
    Default per AWS API is False if the key is absent.
    """
    cw_enabled = configuration.get("PublishCloudWatchMetricsEnabled", False)

    if cw_enabled is True:
        return "COMPLIANT", "PublishCloudWatchMetricsEnabled is True - workgroup publishes query metrics to CloudWatch"

    return "NON_COMPLIANT", "PublishCloudWatchMetricsEnabled is False - workgroup does not publish metrics to CloudWatch"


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
            client = session.client("athena", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "WorkGroupName": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List workgroups (paginated)
        try:
            workgroups = []
            paginator = client.get_paginator("list_work_groups")
            for page in paginator.paginate():
                workgroups.extend(page.get("WorkGroups", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "WorkGroupName": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list workgroups - {classify_error(e)}",
            })
            continue

        if not workgroups:
            continue

        for wg in workgroups:
            wg_name = wg.get("Name")
            total_checked += 1

            # 2. Get full workgroup config (list_work_groups summary does not
            #    include PublishCloudWatchMetricsEnabled, need get_work_group)
            try:
                wg_detail = client.get_work_group(WorkGroup=wg_name).get("WorkGroup", {})
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "WorkGroupName": wg_name,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not fetch workgroup detail - {classify_error(e)}",
                })
                continue

            configuration = wg_detail.get("Configuration", {})
            status, evidence = evaluate_workgroup(configuration)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "WorkGroupName": wg_name,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"athena_workgroup_cloudwatch_logging_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "WorkGroupName", "Status", "Evidence"]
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