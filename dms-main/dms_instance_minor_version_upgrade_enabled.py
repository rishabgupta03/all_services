#!/usr/bin/env python3
"""
Control : dms_instance_minor_version_upgrade_enabled
Title   : DMS replication instance has auto minor version upgrade enabled
Service : AWS DMS (Replication Instances)
Logic   : A replication instance is NON_COMPLIANT if
          AutoMinorVersionUpgrade is False.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "dms_instance_minor_version_upgrade_enabled"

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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    code = e.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
        return f"Auth error ({code})"
    if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    return f"Error: {code}"


def add_row(results, account_id, region, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_replication_instances(client):
    instances, marker = [], None
    while True:
        kwargs = {"Marker": marker} if marker else {}
        resp = client.describe_replication_instances(**kwargs)
        instances.extend(resp.get("ReplicationInstances", []))
        marker = resp.get("Marker")
        if not marker:
            break
    return instances


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("dms", region_name=region)
            instances = list_replication_instances(client)
        except ClientError as e:
            skipped += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue

        for instance in instances:
            instance_id = instance["ReplicationInstanceIdentifier"]
            arn = instance["ReplicationInstanceArn"]
            total_checked += 1

            auto_minor_upgrade = instance.get("AutoMinorVersionUpgrade", False)

            if auto_minor_upgrade:
                status = "COMPLIANT"
                evidence = "Auto minor version upgrade is enabled"
                compliant += 1
            else:
                status = "NON_COMPLIANT"
                evidence = "Auto minor version upgrade is not enabled"
                non_compliant += 1

            add_row(results, account_id, region, instance_id, arn, status, evidence)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
