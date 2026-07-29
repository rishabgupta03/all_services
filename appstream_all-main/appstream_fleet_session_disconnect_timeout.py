#!/usr/bin/env python3
"""
Control : AppStream fleet session disconnect timeout is 5 minutes or less
Logic   : For every AppStream fleet in every enabled region,
          DisconnectTimeoutInSeconds must be <= 300 (5 minutes).

          What DisconnectTimeoutInSeconds means:
            The time after a user disconnects before their streaming session
            is considered ended. If the user reconnects within this window,
            they are connected back to their previous session.
            A shorter timeout = session cleaned up faster = better security
            (abandoned sessions don't linger).

          DisconnectTimeoutInSeconds <= 300 → COMPLIANT   (5 min or less)
          DisconnectTimeoutInSeconds >  300 → NON_COMPLIANT (more than 5 min)
          API error / access denied          → SKIPPED

          Conversion reference:
            5 minutes = 5 * 60 = 300 seconds
          AWS allowed range: 60 – 57,600 seconds
          Field is always present in describe_fleets response (never absent).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME  = "AppStream fleet session disconnect timeout is 5 minutes or less"
MAX_SECONDS   = 300          # 5 minutes in seconds
MAX_MINUTES   = MAX_SECONDS // 60   # 5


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
def seconds_to_human(seconds):
    """Convert seconds to a readable m s string."""
    m = seconds // 60
    s = seconds % 60
    if m == 0:
        return f"{s}s"
    if s == 0:
        return f"{m}m"
    return f"{m}m {s}s"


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

        # No fleets in this region — nothing to evaluate
        if not fleets:
            continue

        for fleet in tqdm(fleets, desc=f"  {region}", leave=False):
            fleet_name  = fleet.get("Name", "N/A")
            fleet_arn   = fleet.get("Arn", "N/A")
            fleet_type  = fleet.get("FleetType", "N/A")
            fleet_state = fleet.get("State", "N/A")

            disconnect_timeout = fleet.get("DisconnectTimeoutInSeconds")

            if disconnect_timeout is None:
                # Field always present per AWS docs — guard anyway
                skipped += 1
                results.append(_row(
                    account_id, region, fleet_name, fleet_arn,
                    fleet_type, fleet_state,
                    "N/A", "N/A", "SKIPPED",
                    "DisconnectTimeoutInSeconds field absent in API response "
                    "— unable to determine compliance",
                ))
                continue

            total_checked  += 1
            timeout_human   = seconds_to_human(disconnect_timeout)
            timeout_minutes = round(disconnect_timeout / 60, 2)

            if disconnect_timeout <= MAX_SECONDS:
                compliant += 1
                status    = "COMPLIANT"
                evidence  = (
                    f"DisconnectTimeoutInSeconds={disconnect_timeout} "
                    f"({timeout_human} / {timeout_minutes} min) is within "
                    f"the 5-minute limit (300s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state})."
                )
            else:
                non_compliant += 1
                status    = "NON_COMPLIANT"
                evidence  = (
                    f"DisconnectTimeoutInSeconds={disconnect_timeout} "
                    f"({timeout_human} / {timeout_minutes} min) exceeds "
                    f"the 5-minute limit (300s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state}). "
                    "Reduce DisconnectTimeoutInSeconds to 300 or less — "
                    "long disconnect windows leave abandoned sessions active, "
                    "increasing security risk."
                )

            results.append(_row(
                account_id, region, fleet_name, fleet_arn,
                fleet_type, fleet_state,
                str(disconnect_timeout), timeout_human,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, name, arn, fleet_type, fleet_state,
         timeout_sec, timeout_human, status, evidence):
    return {
        "Account":                       account,
        "Region":                        region,
        "FleetName":                     name,
        "ResourceArn":                   arn,
        "FleetType":                     fleet_type,
        "FleetState":                    fleet_state,
        "DisconnectTimeoutInSeconds":    timeout_sec,
        "DisconnectTimeoutHuman":        timeout_human,
        "Status":                        status,
        "Evidence":                      evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appstream_fleet_disconnect_timeout_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "FleetName", "ResourceArn",
        "FleetType", "FleetState",
        "DisconnectTimeoutInSeconds", "DisconnectTimeoutHuman",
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
        description="Check: AppStream fleet disconnect timeout is 5 minutes or less"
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