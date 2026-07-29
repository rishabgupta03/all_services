#!/usr/bin/env python3
"""
Control: Storage Gateway file share is encrypted with a KMS CMK.

Checks every Storage Gateway file share (NFS and SMB) in every enabled
region and verifies that KMSEncrypted is true, meaning the share's objects
are encrypted using a customer managed KMS key rather than Amazon S3's
default server-side encryption.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


def chunk(items, size=10):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def describe_file_shares(sgw, nfs_arns, smb_arns):
    """Returns {file_share_arn: {KMSEncrypted, KMSKey, ...}} for both types."""
    details = {}

    for batch in chunk(nfs_arns):
        response = sgw.describe_nfs_file_shares(FileShareARNList=batch)
        for share in response.get("NFSFileShareInfoList", []):
            details[share.get("FileShareARN")] = share

    for batch in chunk(smb_arns):
        response = sgw.describe_smb_file_shares(FileShareARNList=batch)
        for share in response.get("SMBFileShareInfoList", []):
            details[share.get("FileShareARN")] = share

    return details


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
            sgw = session.client("storagegateway", region_name=region)
            paginator = sgw.get_paginator("list_file_shares")
            file_shares = []
            for page in paginator.paginate():
                file_shares.extend(page.get("FileShareInfoList", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "FileShareId": "N/A",
                "FileShareArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        if not file_shares:
            continue

        nfs_arns = [
            fs["FileShareARN"] for fs in file_shares if fs.get("FileShareType") == "NFS"
        ]
        smb_arns = [
            fs["FileShareARN"] for fs in file_shares if fs.get("FileShareType") == "SMB"
        ]

        try:
            details_by_arn = describe_file_shares(sgw, nfs_arns, smb_arns)
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += len(file_shares)
            for fs in file_shares:
                results.append({
                    "Region": region,
                    "FileShareId": fs.get("FileShareId", "N/A"),
                    "FileShareArn": fs.get("FileShareARN", "N/A"),
                    "Status": "SKIPPED",
                    "Evidence": f"Could not describe file share details: {evidence}"
                })
            continue

        for fs in file_shares:
            total_checked += 1
            fs_id = fs.get("FileShareId", "N/A")
            fs_arn = fs.get("FileShareARN", "N/A")
            fs_type = fs.get("FileShareType", "Unknown")

            detail = details_by_arn.get(fs_arn)
            if detail is None:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "FileShareId": fs_id,
                    "FileShareArn": fs_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"No detail returned for this {fs_type} file share"
                })
                continue

            kms_encrypted = detail.get("KMSEncrypted", False)
            kms_key = detail.get("KMSKey")

            if kms_encrypted:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"{fs_type} file share is encrypted with KMS CMK: {kms_key}"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"{fs_type} file share is not encrypted with a KMS CMK"

            results.append({
                "Region": region,
                "FileShareId": fs_id,
                "FileShareArn": fs_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"storagegateway_fileshare_kms_encryption_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "FileShareId", "FileShareArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "FileShareId": row["FileShareId"],
                "FileShareArn": row["FileShareArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Storage Gateway file shares are encrypted with a KMS CMK."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Storage Gateway - File Share Encrypted With KMS CMK"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()