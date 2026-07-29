#!/usr/bin/env python3

"""
Check ID : rds_instance_extended_support
Title    : RDS instance is not enrolled in RDS Extended Support
"""

import argparse
import csv
import botocore
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS instance is not enrolled in RDS Extended Support"

# AWS only added "EngineLifecycleSupport" to describe_db_instances in this
# botocore release. On anything older, the key is silently absent from every
# response - not an error, just missing - which is why every instance was
# falling through to SKIPPED regardless of engine.
MIN_BOTOCORE_VERSION = (1, 34, 131)

# RDS Extended Support only applies to these open-source-based engines.
# Any other engine (SQL Server, Oracle, etc.) will never report this field -
# that is expected and is not a bug, so it gets its own clear SKIPPED reason
# instead of being lumped in with a genuinely missing field.
EXTENDED_SUPPORT_ENGINES = {"mysql", "postgres", "aurora-mysql", "aurora-postgresql"}

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_instance_extended_support-audit"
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

def error_code(exc):
    """Pull a clean error code out of a ClientError, fallback to str(exc)."""
    try:
        return exc.response["Error"]["Code"]
    except Exception:
        return str(exc)


def botocore_supports_lifecycle_field():
    """
    Return (installed_version_str, is_supported_bool).
    Best-effort numeric compare of the installed botocore version against
    the minimum version that actually returns EngineLifecycleSupport.
    """
    installed_str = botocore.__version__
    try:
        installed = tuple(int(p) for p in installed_str.split(".")[:3])
    except ValueError:
        return installed_str, True  # unknown format, don't block the run

    return installed_str, installed >= MIN_BOTOCORE_VERSION


def evaluate_extended_support(instance):
    """Given a DBInstance dict, return (status, evidence)."""
    engine = instance.get("Engine", "unknown")
    lifecycle = instance.get("EngineLifecycleSupport")

    if engine not in EXTENDED_SUPPORT_ENGINES:
        return "SKIPPED", f"Engine '{engine}' is not subject to RDS Extended Support enrollment"

    if lifecycle is None:
        return "SKIPPED", (
            "EngineLifecycleSupport not returned by the API for this "
            "instance - upgrade boto3/botocore and re-run"
        )

    if lifecycle == "open-source-rds-extended-support-disabled":
        return "COMPLIANT", "Instance is not enrolled in RDS Extended Support"

    return "NON_COMPLIANT", f"Instance is enrolled in RDS Extended Support ({lifecycle})"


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
            client = session.client("rds", region_name=region)
            paginator = client.get_paginator("describe_db_instances")
            instances = []
            for page in paginator.paginate():
                instances.extend(page.get("DBInstances", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list DB instances: {error_code(e)}"
            })
            continue

        for instance in instances:

            total_checked += 1
            resource_id = instance.get("DBInstanceIdentifier", "N/A")
            resource_arn = instance.get("DBInstanceArn", "N/A")

            status, evidence = evaluate_extended_support(instance)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"rds_instance_extended_support_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()

        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    installed_version, supported = botocore_supports_lifecycle_field()
    if not supported:
        print(
            f"\n[WARNING] Installed botocore version is {installed_version}. "
            f"EngineLifecycleSupport requires botocore >= "
            f"{'.'.join(map(str, MIN_BOTOCORE_VERSION))}.\n"
            f"          Run: pip install --upgrade boto3 botocore\n"
            f"          Continuing, but MySQL/PostgreSQL/Aurora instances will show as SKIPPED "
            f"until you upgrade.\n"
        )

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {CONTROL_NAME}")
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
