#!/usr/bin/env python3
"""
Control: Direct Connect Connections Span At Least Two Locations Per
Region
------------------------------------------------------------------------
Direct Connect is a REGIONAL service - scanned across every opted-in
region.

UNLIKE every other control in this suite, compliance here is evaluated
per REGION, not per individual connection - "at least two locations" is
a property of the whole set of connections in a region, not any single
resource. So each row in the results/CSV represents one region, with the
underlying connection IDs and their locations summarized in Evidence.

describe_connections() returns every connection in the region directly -
this API does not support a paginator. Each connection has a "location"
field (the DX facility code, e.g. "EqDC2").

Distinct location count across connections NOT in a deleted/rejected
state:
  - 0 connections found -> SKIPPED. Most regions in most accounts have
    no Direct Connect connections at all; marking every empty region
    NON_COMPLIANT would flood the report with false positives rather
    than surfacing a real gap.
  - 1 distinct location  -> NON_COMPLIANT (connections exist, but no
    location redundancy)
  - 2+ distinct locations -> COMPLIANT

Compliant     -> 2 or more distinct connection locations in the region
Non-compliant -> exactly 1 distinct location (connections exist)
Skipped       -> no connections in the region, or the API call itself
                  failed (access denied, throttling, etc.)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Direct Connect Connections Span At Least Two Locations Per Region"
MIN_LOCATIONS_THRESHOLD = 2
INACTIVE_STATES = {"deleted", "rejected"}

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
def classify_error(e: ClientError) -> str:
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "DirectConnectServerException": "Direct Connect service error - skipped",
        "DirectConnectClientException": "Direct Connect request error - skipped",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def evaluate_region_connections(connections: list):
    """
    Returns (status, evidence, connection_ids) based on the distinct set
    of locations across a region's active Direct Connect connections.
    """
    active = [c for c in connections if c.get("connectionState") not in INACTIVE_STATES]

    if not active:
        return (
            "SKIPPED",
            "No active Direct Connect connections found in this region",
            []
        )

    locations = sorted({c.get("location", "unknown") for c in active})
    connection_ids = [c.get("connectionId", "N/A") for c in active]

    if len(locations) >= MIN_LOCATIONS_THRESHOLD:
        return (
            "COMPLIANT",
            f"{len(active)} connection(s) span {len(locations)} distinct "
            f"location(s): {', '.join(locations)}",
            connection_ids
        )

    return (
        "NON_COMPLIANT",
        f"{len(active)} connection(s) span only {len(locations)} location(s): "
        f"{', '.join(locations)} - no location redundancy",
        connection_ids
    )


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
            client = session.client("directconnect", region_name=region)
            response = client.describe_connections()
            connections = response.get("connections", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ConnectionIds": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        status, evidence, connection_ids = evaluate_region_connections(connections)
        total_checked += 1

        if status == "COMPLIANT":
            compliant += 1
        elif status == "NON_COMPLIANT":
            non_compliant += 1
        else:
            skipped += 1

        results.append({
            "Region": region,
            "ConnectionIds": ", ".join(connection_ids) if connection_ids else "N/A",
            "Status": status,
            "Evidence": evidence
        })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"directconnect_multi_location_{account_id}.csv"
    fieldnames = ["Account", "Region", "ConnectionIds", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ConnectionIds": row["ConnectionIds"],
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
    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV report generated: {csv_file}\n")


if __name__ == "__main__":
    main()