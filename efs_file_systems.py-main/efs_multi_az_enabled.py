#!/usr/bin/env python3
"""
Control     : EFS file system should be multi-AZ, with mount targets in more
              than one Availability Zone.
Service     : Amazon EFS
Logic       : For every EFS file system in every enabled region, list its
              mount targets and count the number of DISTINCT Availability
              Zones they span.
                - Mount targets span 2+ distinct AZs -> COMPLIANT
                - Mount targets span only 1 AZ        -> NON_COMPLIANT
                - No mount targets at all              -> NON_COMPLIANT
              Note: EFS "One Zone" storage class file systems can only ever
              have a single mount target in a single AZ by design, so they
              will always fail this control -- this is called out explicitly
              in the evidence rather than left ambiguous.
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "EFS - Multi-AZ (More Than One Mount Target Across AZs)"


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


def distinct_az_count(mount_targets):
    """Count distinct Availability Zones across a list of mount targets."""
    azs = {mt.get("AvailabilityZoneId") or mt.get("AvailabilityZoneName") for mt in mount_targets}
    azs.discard(None)
    return len(azs)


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
            one_zone = fs.get("AvailabilityZoneName") is not None  # set only for One Zone storage class

            try:
                mt_pages = efs.get_paginator("describe_mount_targets").paginate(FileSystemId=fs_id)
                mount_targets = [mt for page in mt_pages for mt in page.get("MountTargets", [])]
            except ClientError as e:
                total_checked -= 1
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                    "Status": "SKIPPED", "Evidence": classify_error(e),
                })
                continue

            az_count = distinct_az_count(mount_targets)
            mt_count = len(mount_targets)
            one_zone_note = " (One Zone storage class file system -- single AZ by design)" if one_zone else ""

            if az_count >= 2:
                status = "COMPLIANT"
                compliant += 1
                evidence = (
                    f"File system has {mt_count} mount target(s) spanning {az_count} "
                    f"distinct Availability Zones."
                )
            elif mt_count == 0:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"File system has no mount targets configured{one_zone_note}."
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"File system has {mt_count} mount target(s) but only {az_count} "
                    f"distinct Availability Zone{one_zone_note}."
                )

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
    filename = f"EFS_MultiAZ_MountTargets_{account_id}_{timestamp}.csv"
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
        description="Audit EFS file systems for multi-AZ mount target coverage."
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