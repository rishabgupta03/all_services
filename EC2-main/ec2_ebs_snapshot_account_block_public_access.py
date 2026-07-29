#!/usr/bin/env python3
"""
Check ID : ec2_ebs_snapshot_account_block_public_access
Title    : All EBS snapshots have public access blocked
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CHECK_ID = "ec2_ebs_snapshot_account_block_public_access"
TITLE = "All EBS snapshots have public access blocked"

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
            state = ec2.get_snapshot_block_public_access_state().get("State", "unblocked")
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": region,
                "ResourceArn": f"arn:aws:ec2:{region}:{account_id}:snapshot-block-public-access-state",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        total_checked += 1
        if state == "block-all-sharing":
            status = "COMPLIANT"
            compliant += 1
            evidence = "Snapshot public access is fully blocked (state=block-all-sharing)"
        else:
            status = "NON_COMPLIANT"
            non_compliant += 1
            evidence = f"Snapshot public access is not fully blocked (state={state})"

        results.append({
            "Account": account_id,
            "Region": region,
            "ResourceId": region,
            "ResourceArn": f"arn:aws:ec2:{region}:{account_id}:snapshot-block-public-access-state",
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
