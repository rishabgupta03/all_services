#!/usr/bin/env python3

"""
Check ID : rds_instance_deprecated_engine_version
Title    : RDS instance uses a supported engine version
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS instance uses a supported engine version"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_instance_deprecated_engine_version-audit"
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


def lookup_engine_status(client, engine, engine_version, cache):
    """
    Return the AWS-reported Status ('available', 'deprecated', etc.) for an
    exact engine + engine_version pair, using a per-region cache.

    IncludeAll=True is required here: by default describe_db_engine_versions
    silently drops deprecated / no-longer-orderable versions from the result,
    which is exactly the versions this control needs to catch. Without it,
    every deprecated MySQL/MariaDB/Postgres/etc. instance comes back with an
    empty result and gets wrongly marked SKIPPED instead of NON_COMPLIANT.
    """
    cache_key = (engine, engine_version)
    if cache_key in cache:
        return cache[cache_key]

    versions = client.describe_db_engine_versions(
        Engine=engine,
        EngineVersion=engine_version,
        IncludeAll=True
    ).get("DBEngineVersions", [])

    status = versions[0].get("Status") if versions else None
    cache[cache_key] = status
    return status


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

        engine_status_cache = {}

        for instance in instances:

            total_checked += 1
            resource_id = instance.get("DBInstanceIdentifier", "N/A")
            resource_arn = instance.get("DBInstanceArn", "N/A")
            engine = instance.get("Engine")
            engine_version = instance.get("EngineVersion")

            try:
                engine_status = lookup_engine_status(
                    client, engine, engine_version, engine_status_cache
                )

                if engine_status is None:
                    status = "SKIPPED"
                    skipped += 1
                    evidence = f"Could not determine support status for {engine} {engine_version}"
                elif engine_status == "available":
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = f"{engine} {engine_version} is a supported engine version"
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = f"{engine} {engine_version} is {engine_status}"

            except ClientError as e:
                status = "SKIPPED"
                skipped += 1
                evidence = f"Could not check engine version: {error_code(e)}"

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
    filename = f"rds_instance_deprecated_engine_version_{account_id}.csv"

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
