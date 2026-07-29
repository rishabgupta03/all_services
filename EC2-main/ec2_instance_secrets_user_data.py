#!/usr/bin/env python3
"""
Check ID : ec2_instance_secrets_user_data
Title    : EC2 instance user data contains no secrets
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CHECK_ID = "ec2_instance_secrets_user_data"
TITLE = "EC2 instance user data contains no secrets"
import base64
import re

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

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                                    # AWS access key id
    re.compile(r"(?i)aws_secret_access_key\s*[:=]"),
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*\S+"),
]


def contains_secret(text):
    """Very lightweight pattern scan for obvious hardcoded credentials.
    Not a substitute for a real secrets scanner, but enough to flag the
    common mistakes (keys/passwords pasted straight into user data)."""
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return True, pattern.pattern
    return False, ""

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
            paginator = ec2.get_paginator("describe_instances")

            for page in paginator.paginate(
                Filters=[{"Name": "instance-state-name",
                          "Values": ["pending", "running", "stopping", "stopped"]}]
            ):
                for reservation in page.get("Reservations", []):
                    for instance in reservation.get("Instances", []):
                        instance_id = instance.get("InstanceId", "N/A")
                        arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"

                        try:
                            attr = ec2.describe_instance_attribute(
                                InstanceId=instance_id, Attribute="userData"
                            )
                            raw = attr.get("UserData", {}).get("Value")
                        except ClientError as e:
                            skipped += 1
                            results.append({
                                "Account": account_id,
                                "Region": region,
                                "ResourceId": instance_id,
                                "ResourceArn": arn,
                                "Status": "SKIPPED",
                                "Evidence": classify_error(e),
                            })
                            continue

                        total_checked += 1

                        if not raw:
                            status = "COMPLIANT"
                            compliant += 1
                            evidence = "Instance has no user data"
                        else:
                            decoded = base64.b64decode(raw).decode("utf-8", errors="ignore")
                            found, _pattern = contains_secret(decoded)
                            if found:
                                status = "NON_COMPLIANT"
                                non_compliant += 1
                                evidence = "User data appears to contain a hardcoded secret or credential"
                            else:
                                status = "COMPLIANT"
                                compliant += 1
                                evidence = "No obvious secrets found in instance user data"

                        results.append({
                            "Account": account_id,
                            "Region": region,
                            "ResourceId": instance_id,
                            "ResourceArn": arn,
                            "Status": status,
                            "Evidence": evidence,
                        })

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
