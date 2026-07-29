#!/usr/bin/env python3
"""
Check ID : ec2_ebs_public_snapshot
Title    : EBS snapshot is not public
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CHECK_ID = "ec2_ebs_public_snapshot"
TITLE = "EBS snapshot is not public"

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
    """Turn a ClientError into a short, human-readable SKIPPED reason
    instead of dumping a raw traceback into the evidence column."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "UnauthorizedOperation", "AuthFailure"):
        return f"SKIPPED - access denied ({code})"
    if code in ("RequestLimitExceeded", "Throttling"):
        return f"SKIPPED - request throttled ({code})"
    if code in ("InvalidSnapshot.NotFound", "InvalidAMIID.NotFound"):
        return f"SKIPPED - resource not found ({code})"
    return f"SKIPPED - {code}"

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

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ec2 = session.client("ec2", region_name=region)
            snapshots = []
            paginator = ec2.get_paginator("describe_snapshots")
            for page in paginator.paginate(OwnerIds=["self"]):
                snapshots.extend(page.get("Snapshots", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        for snap in snapshots:
            total_checked += 1
            snap_id = snap.get("SnapshotId", "N/A")
            arn = f"arn:aws:ec2:{region}::snapshot/{snap_id}"

            try:
                attr = ec2.describe_snapshot_attribute(
                    SnapshotId=snap_id, Attribute="createVolumePermission"
                )
                is_public = any(
                    p.get("Group") == "all"
                    for p in attr.get("CreateVolumePermissions", [])
                )
            except ClientError as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": snap_id,
                    "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })
                continue

            if is_public:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Snapshot create-volume permission granted to 'all' (public)"
            else:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Snapshot is not shared publicly"

            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": snap_id,
                "ResourceArn": arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CHECK_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename

# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    csv_file = write_csv(results, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL        : {CHECK_ID}")
    print(f"TITLE          : {TITLE}")
    print(f"ACCOUNT        : {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Generated  : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
