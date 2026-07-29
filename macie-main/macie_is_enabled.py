#!/usr/bin/env python3
"""
Control : Amazon Macie is enabled

Logic   :
  For every enabled AWS region, call get_macie_session and check status.

  Status values from API:
    ENABLED → Macie is on and all activities are running   → COMPLIANT
    PAUSED  → Macie account exists but all activities are  → NON_COMPLIANT
              suspended (paused). Data is not being
              monitored or analyzed.

  If Macie has never been enabled in the region:
    → API throws AccessDeniedException with message
      "Macie is not enabled"                               → NON_COMPLIANT

  Why PAUSED is NON_COMPLIANT:
    A PAUSED Macie account is not monitoring your S3 buckets,
    not generating findings, and not publishing to Security Hub.
    It is functionally equivalent to being off for security purposes.

  One row per region in the CSV.
  No pagination — get_macie_session is a single call per region.
  Applies to ALL account types (admin, member, standalone).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Amazon Macie is enabled"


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
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        resource_arn = (
            f"arn:aws:macie2:{region}:{account_id}:session"
        )
        total_checked += 1

        try:
            client        = session.client("macie2", region_name=region)
            macie_session = client.get_macie_session()

            status       = macie_session.get("status", "UNKNOWN")
            created_at   = macie_session.get("createdAt", "N/A")
            updated_at   = macie_session.get("updatedAt", "N/A")
            publish_freq = macie_session.get(
                "findingPublishingFrequency", "N/A")
            service_role = macie_session.get("serviceRole", "N/A")

            if status == "ENABLED":
                compliant += 1
                result_status = "COMPLIANT"
                evidence = (
                    f"Amazon Macie is ENABLED in region {region}. "
                    f"All Macie activities are running. "
                    f"Finding publishing frequency: {publish_freq}. "
                    f"Enabled since: {created_at}. "
                    f"Last updated: {updated_at}."
                )
            elif status == "PAUSED":
                non_compliant += 1
                result_status = "NON_COMPLIANT"
                evidence = (
                    f"Amazon Macie status is PAUSED in region {region}. "
                    "Macie account exists but ALL activities are suspended — "
                    "S3 buckets are NOT being monitored, findings are NOT "
                    "being generated, and Security Hub is NOT receiving "
                    f"updates. Last updated: {updated_at}. "
                    "Resume Macie by setting status to ENABLED."
                )
            else:
                non_compliant += 1
                result_status = "NON_COMPLIANT"
                evidence = (
                    f"Amazon Macie status is '{status}' in region {region}. "
                    "Expected ENABLED. Manual review required."
                )

            results.append(_row(
                account_id, region, status,
                resource_arn, publish_freq, result_status, evidence,
            ))

        except ClientError as e:
            code    = e.response["Error"]["Code"]
            message = e.response["Error"].get("Message", "")

            # Macie never enabled in this region
            if code == "AccessDeniedException" and (
                "Macie is not enabled" in message
                or "macie" in message.lower()
            ):
                non_compliant += 1
                results.append(_row(
                    account_id, region, "NOT_ENABLED",
                    resource_arn, "N/A", "NON_COMPLIANT",
                    f"Amazon Macie has never been enabled in region "
                    f"{region}. Enable Macie to start monitoring S3 "
                    "buckets for sensitive data and security issues.",
                ))
            elif code in ("AccessDeniedException",
                          "UnauthorizedAccess",
                          "AuthFailure"):
                # Genuine access denied — can't determine state
                non_compliant += 1
                results.append(_row(
                    account_id, region, "ACCESS_DENIED",
                    resource_arn, "N/A", "NON_COMPLIANT",
                    f"Access denied when checking Macie status in region "
                    f"{region}: {code}. Unable to confirm Macie is enabled.",
                ))
            else:
                skipped += 1
                results.append(_row(
                    account_id, region, "N/A",
                    resource_arn, "N/A", "SKIPPED",
                    f"Unexpected API error in region {region}: {code}. "
                    "Manual verification required.",
                ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, macie_status, resource_arn,
         publish_freq, status, evidence):
    return {
        "Account":                account,
        "Region":                 region,
        "MacieStatus":            macie_status,
        "ResourceArn":            resource_arn,
        "FindingPublishFrequency": publish_freq,
        "Status":                 status,
        "Evidence":               evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"macie_enabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "MacieStatus", "ResourceArn",
        "FindingPublishFrequency", "Status", "Evidence",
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
        description="Check: Amazon Macie is enabled in all regions"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}  (regions)")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()