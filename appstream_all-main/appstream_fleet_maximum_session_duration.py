#!/usr/bin/env python3
"""
Control : AppStream fleet maximum user session duration is less than 10 hours
Logic   : For every AppStream fleet in every enabled region,
          MaxUserDurationInSeconds must be LESS THAN 36000 (10 hours).

          MaxUserDurationInSeconds <  36000 → COMPLIANT
          MaxUserDurationInSeconds >= 36000 → NON_COMPLIANT
          API error / access denied          → SKIPPED

          Conversion reference:
            10 hours = 10 * 60 * 60 = 36,000 seconds
          AWS allowed range: 600 – 432,000 seconds
          Field is always present in describe_fleets response (never absent).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME    = "AppStream fleet maximum user session duration is less than 10 hours"
MAX_SECONDS     = 36_000          # 10 hours in seconds
MAX_HOURS       = MAX_SECONDS / 3600   # 10.0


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
def seconds_to_hms(seconds):
    """Convert seconds to a human-readable h m s string."""
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h}h {m}m {s}s"


def list_all_fleets(client):
    """Paginate describe_fleets and return all fleet dicts."""
    fleets    = []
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
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not fleets:
            # No fleets in this region — nothing to evaluate
            continue

        for fleet in tqdm(fleets, desc=f"  {region}", leave=False):
            fleet_name  = fleet.get("Name", "N/A")
            fleet_arn   = fleet.get("Arn", "N/A")
            fleet_type  = fleet.get("FleetType", "N/A")
            fleet_state = fleet.get("State", "N/A")

            max_duration = fleet.get("MaxUserDurationInSeconds")

            if max_duration is None:
                # Field always present per AWS docs — guard anyway
                skipped += 1
                results.append(_row(
                    account_id, region, fleet_name, fleet_arn,
                    fleet_type, fleet_state,
                    "N/A", "N/A", "SKIPPED",
                    "MaxUserDurationInSeconds field absent in API response "
                    "— unable to determine compliance",
                ))
                continue

            total_checked += 1
            duration_human = seconds_to_hms(max_duration)
            duration_hours = round(max_duration / 3600, 2)

            if max_duration < MAX_SECONDS:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"MaxUserDurationInSeconds={max_duration} "
                    f"({duration_human} / {duration_hours}h) is less than "
                    f"the 10-hour limit (36000s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state})."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"MaxUserDurationInSeconds={max_duration} "
                    f"({duration_human} / {duration_hours}h) is >= 10 hours "
                    f"(36000s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state}). "
                    "Reduce MaxUserDurationInSeconds to below 36000 "
                    "to comply with this control."
                )

            results.append(_row(
                account_id, region, fleet_name, fleet_arn,
                fleet_type, fleet_state,
                str(max_duration), duration_human,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, name, arn, fleet_type, fleet_state,
         max_sec, max_human, status, evidence):
    return {
        "Account":                    account,
        "Region":                     region,
        "FleetName":                  name,
        "ResourceArn":                arn,
        "FleetType":                  fleet_type,
        "FleetState":                 fleet_state,
        "MaxUserDurationInSeconds":   max_sec,
        "MaxUserDurationHuman":       max_human,
        "Status":                     status,
        "Evidence":                   evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appstream_fleet_max_session_duration_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "FleetName", "ResourceArn",
        "FleetType", "FleetState",
        "MaxUserDurationInSeconds", "MaxUserDurationHuman",
        "Status", "Evidence",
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
        description="Check: AppStream fleet max user session duration < 10 hours"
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