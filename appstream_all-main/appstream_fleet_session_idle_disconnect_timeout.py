#!/usr/bin/env python3
"""
Control : AppStream fleet session idle disconnect timeout is 10 minutes or less

What IdleDisconnectTimeoutInSeconds means:
  The time a user can be IDLE (no keyboard/mouse input) before they are
  disconnected from their streaming session.
  After this fires, DisconnectTimeoutInSeconds countdown then begins.

  Value = 0  → feature is DISABLED (users never disconnected due to inactivity)
  Value = 60–36000 → feature is enabled, disconnects after N seconds of idle

Compliance logic:
  0              → NON_COMPLIANT — idle timeout disabled; idle sessions
                   never auto-disconnect, which is a security risk
  1  – 600       → COMPLIANT    — 10 minutes or less  ✅
  601 – 36000    → NON_COMPLIANT — more than 10 minutes ❌

  10 minutes = 10 * 60 = 600 seconds

  IMPORTANT: The field is ALWAYS present in describe_fleets response.
  Default value from AWS is 0 (disabled).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "AppStream fleet session idle disconnect timeout is 10 minutes or less"
MAX_SECONDS  = 600       # 10 minutes in seconds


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
    if seconds == 0:
        return "disabled (0)"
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

            idle_timeout = fleet.get("IdleDisconnectTimeoutInSeconds")

            if idle_timeout is None:
                # Field always present per AWS docs — guard anyway
                skipped += 1
                results.append(_row(
                    account_id, region, fleet_name, fleet_arn,
                    fleet_type, fleet_state,
                    "N/A", "N/A", "SKIPPED",
                    "IdleDisconnectTimeoutInSeconds field absent in API "
                    "response — unable to determine compliance",
                ))
                continue

            total_checked += 1
            timeout_human  = seconds_to_human(idle_timeout)

            # ── Special case: 0 = feature disabled ────────────────────
            if idle_timeout == 0:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"IdleDisconnectTimeoutInSeconds=0 — idle disconnect "
                    f"is DISABLED for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state}). "
                    "Users who become idle are never automatically "
                    "disconnected, leaving sessions open indefinitely. "
                    "Set a value between 1 and 600 seconds (10 minutes) "
                    "to auto-disconnect idle users."
                )

            # ── 1–600: enabled and within the 10-minute limit ─────────
            elif idle_timeout <= MAX_SECONDS:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"IdleDisconnectTimeoutInSeconds={idle_timeout} "
                    f"({timeout_human}) is within the 10-minute limit "
                    f"(600s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state})."
                )

            # ── > 600: enabled but exceeds 10-minute limit ────────────
            else:
                non_compliant += 1
                timeout_minutes = round(idle_timeout / 60, 2)
                status   = "NON_COMPLIANT"
                evidence = (
                    f"IdleDisconnectTimeoutInSeconds={idle_timeout} "
                    f"({timeout_human} / {timeout_minutes} min) exceeds "
                    f"the 10-minute limit (600s) for fleet '{fleet_name}' "
                    f"(type: {fleet_type}, state: {fleet_state}). "
                    "Reduce IdleDisconnectTimeoutInSeconds to 600 or less "
                    "to limit idle session exposure."
                )

            results.append(_row(
                account_id, region, fleet_name, fleet_arn,
                fleet_type, fleet_state,
                str(idle_timeout), timeout_human,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, name, arn, fleet_type, fleet_state,
         idle_sec, idle_human, status, evidence):
    return {
        "Account":                            account,
        "Region":                             region,
        "FleetName":                          name,
        "ResourceArn":                        arn,
        "FleetType":                          fleet_type,
        "FleetState":                         fleet_state,
        "IdleDisconnectTimeoutInSeconds":     idle_sec,
        "IdleDisconnectTimeoutHuman":         idle_human,
        "Status":                             status,
        "Evidence":                           evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appstream_fleet_idle_disconnect_timeout_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "FleetName", "ResourceArn",
        "FleetType", "FleetState",
        "IdleDisconnectTimeoutInSeconds", "IdleDisconnectTimeoutHuman",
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
        description="Check: AppStream fleet idle disconnect timeout <= 10 minutes"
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