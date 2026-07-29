#!/usr/bin/env python3
"""
Control: GuardDuty Detector Is Managed by an Administrator Account,
         OR Is Itself the Administrator with Member Accounts
Checks that the GuardDuty detector in each region is part of a multi-account
GuardDuty structure - i.e. this account is EITHER:
  (a) a member account with an active administrator relationship, OR
  (b) the administrator account actively managing one or more member accounts.
A standalone detector with no administrator/member relationship at all is
NON_COMPLIANT, as is a region where GuardDuty isn't enabled.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "GuardDuty Detector Administrator/Member Relationship"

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
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError):
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied for the GuardDuty API in this region",
        "UnrecognizedClientException": "Invalid credentials for this region",
        "BadRequestException": "Invalid request sent to GuardDuty API",
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
        "InternalServerErrorException": "GuardDuty service error in this region",
    }
    return reasons.get(code, f"AWS error: {code}")


def evaluate_admin_member_relationship(gd_client, detector_id):
    """
    Core control logic.
    Returns (status, evidence)
    """
    # Case 1: is this account a MEMBER managed by an administrator?
    admin_resp = gd_client.get_administrator_account(DetectorId=detector_id)
    administrator = admin_resp.get("Administrator", {})

    if administrator and administrator.get("RelationshipStatus") == "Enabled":
        admin_account_id = administrator.get("AccountId", "Unknown")
        return (
            "COMPLIANT",
            f"Account is a GuardDuty member with an active administrator: {admin_account_id}",
        )

    # Case 2: is this account itself the ADMINISTRATOR with active members?
    members = []
    paginator = gd_client.get_paginator("list_members")
    for page in paginator.paginate(DetectorId=detector_id):
        members.extend(page.get("Members", []))

    enabled_members = [m for m in members if m.get("RelationshipStatus") == "Enabled"]

    if enabled_members:
        return (
            "COMPLIANT",
            f"Account is the GuardDuty administrator actively managing {len(enabled_members)} member account(s)",
        )

    if members:
        return (
            "NON_COMPLIANT",
            f"{len(members)} member account(s) found but none have an active (Enabled) relationship",
        )

    return (
        "NON_COMPLIANT",
        "Standalone detector - no administrator or member account relationship found",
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
            gd_client = session.client("guardduty", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not create client: {e}",
            })
            continue

        try:
            detector_resp = gd_client.list_detectors()
            detector_ids = detector_resp.get("DetectorIds", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not detector_ids:
            # GuardDuty not enabled in this region - counts as a checked, non-compliant finding
            total_checked += 1
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "Status": "NON_COMPLIANT",
                "Evidence": "GuardDuty is not enabled in this region (no detector found)",
            })
            continue

        for detector_id in detector_ids:
            total_checked += 1
            try:
                status, evidence = evaluate_admin_member_relationship(gd_client, detector_id)
            except ClientError as e:
                status = "SKIPPED"
                evidence = classify_error(e)
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating detector: {e}"

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": detector_id,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"guardduty_admin_member_control_{account_id}.csv"
    fieldnames = ["Account", "Region", "DetectorId", "Status", "Evidence"]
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
        description="GuardDuty Detector Administrator/Member Relationship Control"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()