#!/usr/bin/env python3
"""
Control : AppStream fleet has default internet access disabled
Logic   : For every AppStream fleet in every enabled region,
          the field EnableDefaultInternetAccess must be False.

          EnableDefaultInternetAccess = False → COMPLIANT
          EnableDefaultInternetAccess = True  → NON_COMPLIANT
          API error / access denied           → SKIPPED

          Note: AppStream is a regional service. Each region is scanned
          independently. Fleets in all opted-in regions are checked.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "AppStream fleet has default internet access disabled"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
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
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def list_all_fleets(client):
    """Paginate describe_fleets and return all fleet dicts."""
    fleets = []
    paginator = client.get_paginator("describe_fleets")
    for page in paginator.paginate():
        fleets.extend(page.get("Fleets", []))
    return fleets


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client = session.client("appstream", region_name=region)
            fleets = list_all_fleets(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not fleets:
            # No fleets in this region — nothing to check, skip silently
            # (not a compliance finding; region just has no AppStream fleets)
            continue

        for fleet in tqdm(fleets, desc=f"  {region}", leave=False):
            fleet_name  = fleet.get("Name", "N/A")
            fleet_arn   = fleet.get("Arn", "N/A")
            fleet_type  = fleet.get("FleetType", "N/A")
            fleet_state = fleet.get("State", "N/A")

            # EnableDefaultInternetAccess is always present in describe_fleets
            # response — it is a boolean field, never absent
            internet_access = fleet.get("EnableDefaultInternetAccess")

            if internet_access is None:
                # Extremely unlikely but guard against it
                skipped += 1
                results.append(_row(
                    account_id, region, fleet_name, fleet_arn,
                    fleet_type, fleet_state,
                    "SKIPPED",
                    "EnableDefaultInternetAccess field absent in API response "
                    "— unable to determine compliance",
                ))
                continue

            total_checked += 1

            if not internet_access:
                # False → internet access is DISABLED → COMPLIANT
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"EnableDefaultInternetAccess=False — default internet "
                    f"access is disabled for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state})."
                )
            else:
                # True → internet access is ENABLED → NON_COMPLIANT
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"EnableDefaultInternetAccess=True — default internet "
                    f"access is ENABLED for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state}). "
                    "Disable it to prevent fleet instances from accessing "
                    "the internet by default."
                )

            results.append(_row(
                account_id, region, fleet_name, fleet_arn,
                fleet_type, fleet_state, status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, name, arn, fleet_type,
         fleet_state, status, evidence):
    return {
        "Account":                   account,
        "Region":                    region,
        "FleetName":                 name,
        "ResourceArn":               arn,
        "FleetType":                 fleet_type,
        "FleetState":                fleet_state,
        "Status":                    status,
        "Evidence":                  evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appstream_fleet_default_internet_access_disabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "FleetName", "ResourceArn",
        "FleetType", "FleetState", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: AppStream fleet has default internet access disabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()