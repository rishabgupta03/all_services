#!/usr/bin/env python3
"""
Control     : EFS file system should not have an access point that allows
              access to the root directory ("/").
Service     : Amazon EFS
Logic       : For every EFS file system in every enabled region, inspect all
              associated access points. An access point whose RootDirectory
              path is "/" (or unset, which defaults to "/") grants access to
              the entire file system and is flagged NON_COMPLIANT. A file
              system with no access points at all is COMPLIANT (there is no
              access point exposing the root).
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "EFS - Access Point Root Directory Restriction"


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
        "AccessPointNotFound": "Access point no longer exists (deleted mid-scan)",
        "ThrottlingException": "Throttled by AWS API",
        "Throttling": "Throttled by AWS API",
    }
    return friendly.get(code, f"AWS error: {code}")


def is_root_exposed(root_directory):
    """True if an access point's RootDirectory effectively exposes the FS root."""
    path = (root_directory or {}).get("Path", "/")
    return path in ("", "/")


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
            fs_id = fs["FileSystemId"]
            fs_arn = fs.get("FileSystemArn", "N/A")

            try:
                ap_pages = efs.get_paginator("describe_access_points").paginate(FileSystemId=fs_id)
                access_points = [ap for page in ap_pages for ap in page.get("AccessPoints", [])]
            except ClientError as e:
                total_checked += 1
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                    "Status": "SKIPPED", "Evidence": classify_error(e),
                })
                continue

            if not access_points:
                total_checked += 1
                compliant += 1
                results.append({
                    "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                    "Status": "COMPLIANT",
                    "Evidence": "No access points configured; root directory is not exposed via any access point.",
                })
                continue

            for ap in access_points:
                total_checked += 1
                ap_id = ap.get("AccessPointId", "N/A")
                ap_arn = ap.get("AccessPointArn", "N/A")
                root_dir = ap.get("RootDirectory", {})
                path = root_dir.get("Path", "/")

                if is_root_exposed(root_dir):
                    non_compliant += 1
                    status = "NON_COMPLIANT"
                    evidence = (
                        f"Access point '{ap_id}' on file system '{fs_id}' uses root path "
                        f"'{path}', granting access to the entire file system."
                    )
                else:
                    compliant += 1
                    status = "COMPLIANT"
                    evidence = (
                        f"Access point '{ap_id}' on file system '{fs_id}' restricts access "
                        f"to '{path}'."
                    )

                results.append({
                    "Region": region, "ResourceId": ap_id, "ResourceArn": ap_arn,
                    "Status": status, "Evidence": evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"EFS_AccessPoint_RootDir_{account_id}_{timestamp}.csv"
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
        description="Audit EFS access points for root-directory exposure."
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