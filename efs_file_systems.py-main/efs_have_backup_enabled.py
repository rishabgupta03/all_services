#!/usr/bin/env python3
"""
Control     : EFS file system should have automatic backups enabled.
Service     : Amazon EFS
Logic       : For every EFS file system in every enabled region, call
              describe_backup_policy and inspect BackupPolicy.Status.
                - "ENABLED" / "ENABLING"   -> COMPLIANT
                - "DISABLED" / "DISABLING" -> NON_COMPLIANT
                - No policy ever set (PolicyNotFound) -> NON_COMPLIANT
                  (AWS Backup is off by default until explicitly enabled)
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "EFS - Automatic Backups Enabled"

ENABLED_STATES = {"ENABLED", "ENABLING"}


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.client("sts")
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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Turn a ClientError into one short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown") if hasattr(e, "response") else "Unknown"
    friendly = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "FileSystemNotFound": "File system no longer exists (deleted mid-scan)",
        "ThrottlingException": "Throttled by AWS API",
        "Throttling": "Throttled by AWS API",
    }
    return friendly.get(code, f"AWS error: {code}")


def get_backup_status(efs, fs_id):
    """
    Return the BackupPolicy status string for a file system.
    Returns "DISABLED" if no policy has ever been set (PolicyNotFound),
    since that means backups have never been turned on.
    """
    try:
        policy = efs.describe_backup_policy(FileSystemId=fs_id)
        return policy.get("BackupPolicy", {}).get("Status", "DISABLED")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "PolicyNotFound":
            return "DISABLED"
        raise


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            efs = session.client("efs", region_name=region)
            fs_pages = efs.get_paginator("describe_file_systems").paginate()
            file_systems = [fs for page in fs_pages for fs in page.get("FileSystems", [])]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            reason = classify_error(e) if isinstance(e, ClientError) else "Region endpoint not reachable"
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue

        for fs in tqdm(file_systems, desc=f"  {region}", leave=False):
            total_checked += 1
            fs_id = fs.get("FileSystemId", "N/A")
            fs_arn = fs.get("FileSystemArn", "N/A")

            try:
                backup_status = get_backup_status(efs, fs_id)
                if backup_status in ENABLED_STATES:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = f"Automatic backups are enabled (BackupPolicy status: {backup_status})."
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = f"Automatic backups are NOT enabled (BackupPolicy status: {backup_status})."
            except ClientError as e:
                total_checked -= 1
                skipped += 1
                status = "SKIPPED"
                evidence = classify_error(e)

            results.append({
                "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"EFS_BackupEnabled_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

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
    parser = argparse.ArgumentParser(
        description="Audit EFS file systems for automatic backups enabled."
    )
    parser.add_argument("-R", "--role-arn", default=None, help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control          : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")


if __name__ == "__main__":
    main()