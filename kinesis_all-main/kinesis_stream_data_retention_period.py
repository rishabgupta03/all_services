#!/usr/bin/env python3
"""
Control: Kinesis stream retains data for at least the required minimum
number of hours.

Checks every Kinesis Data Stream in every enabled region and verifies that
RetentionPeriodHours meets or exceeds a configurable minimum (default: 24
hours, which is the Kinesis default/floor retention period).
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


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, min_retention_hours=24):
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
            kinesis = session.client("kinesis", region_name=region)
            paginator = kinesis.get_paginator("list_streams")
            stream_names = []
            for page in paginator.paginate():
                stream_names.extend(page.get("StreamNames", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "StreamName": "N/A",
                "StreamArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for stream_name in stream_names:
            total_checked += 1

            try:
                summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "StreamName": stream_name,
                    "StreamArn": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            stream_arn = summary.get("StreamARN", "N/A")
            retention_hours = summary.get("RetentionPeriodHours", 0)

            if retention_hours >= min_retention_hours:
                status = "COMPLIANT"
                compliant += 1
                evidence = (
                    f"Retention period is {retention_hours} hour(s), "
                    f"meets minimum of {min_retention_hours} hour(s)"
                )
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"Retention period is only {retention_hours} hour(s), "
                    f"below minimum of {min_retention_hours} hour(s)"
                )

            results.append({
                "Region": region,
                "StreamName": stream_name,
                "StreamArn": stream_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"kinesis_retention_period_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "StreamName", "StreamArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "StreamName": row["StreamName"],
                "StreamArn": row["StreamArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Kinesis Data Streams retain data for at least the required minimum hours."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    parser.add_argument(
        "--min-retention-hours",
        type=int,
        default=24,
        help="Minimum retention period in hours required to be COMPLIANT (default: 24)"
    )
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Kinesis - Stream Retains Data for Minimum Required Hours"

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, min_retention_hours=args.min_retention_hours
    )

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