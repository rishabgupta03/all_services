#!/usr/bin/env python3
"""
Control : Macie automated sensitive data discovery is enabled

Logic   :
  For every enabled AWS region, check if Amazon Macie's automated
  sensitive data discovery is ENABLED.

  Three-step evaluation per region:
    Step 1: get_macie_session
      → If Macie is not enabled in the region → SKIPPED
        (can't check automated discovery if Macie itself is not on)
      → If account is a MEMBER account → SKIPPED
        (control only applies to administrator and standalone accounts)

    Step 2: get_automated_discovery_configuration
      → status = ENABLED  → COMPLIANT
      → status = DISABLED → NON_COMPLIANT

  Why this control matters:
    Automated sensitive data discovery continuously samples S3 objects
    across all buckets and builds sensitivity profiles. Without it enabled,
    you have no ongoing visibility into where sensitive data (PII, secrets,
    financial data) resides in your S3 estate.

  API notes:
    - client: macie2
    - get_macie_session: check if Macie is enabled + account type
    - get_automated_discovery_configuration: get status
    - No pagination — single call returns the config
    - Macie is regional — each region checked independently
    - Throws AccessDeniedException if Macie is not enabled
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Macie automated sensitive data discovery is enabled"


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
            f"arn:aws:macie2:{region}:{account_id}:"
            "automated-discovery-configuration"
        )

        try:
            client = session.client("macie2", region_name=region)

            # ── Step 1: check if Macie is enabled + get account type ───
            try:
                macie_session = client.get_macie_session()
            except ClientError as e:
                code = e.response["Error"]["Code"]
                # Macie not enabled in this region
                if code in ("AccessDeniedException",
                            "ValidationException"):
                    skipped += 1
                    results.append(_row(
                        account_id, region, "N/A",
                        resource_arn, "NOT_ENABLED", "SKIPPED",
                        f"Macie is not enabled in this region: {code}. "
                        "Enable Macie first before automated discovery "
                        "can be configured.",
                    ))
                    continue
                raise

            # Check account status
            macie_status = macie_session.get("status", "")
            if macie_status != "ENABLED":
                skipped += 1
                results.append(_row(
                    account_id, region, "N/A",
                    resource_arn, "NOT_ENABLED", "SKIPPED",
                    f"Macie status is '{macie_status}' in this region. "
                    "Enable Macie before automated discovery can be used.",
                ))
                continue

            # Member accounts are not applicable for this control
            account_type = macie_session.get("serviceRole", "")
            # get_macie_session doesn't return account type directly —
            # check via get_administrator_account
            try:
                admin_resp   = client.get_administrator_account()
                admin_acct   = admin_resp.get("administrator")
                is_member    = admin_acct is not None
            except ClientError:
                is_member = False

            if is_member:
                skipped += 1
                results.append(_row(
                    account_id, region, "N/A",
                    resource_arn, "N/A", "SKIPPED",
                    "This is a Macie MEMBER account. The control only "
                    "applies to administrator and standalone accounts. "
                    "Check the administrator account for this control.",
                ))
                continue

            # ── Step 2: get automated discovery configuration ──────────
            config = client.get_automated_discovery_configuration()
            status = config.get("status", "DISABLED")
            first_enabled  = config.get("firstEnabledAt", "never")
            last_updated   = config.get("lastUpdatedAt", "N/A")
            disabled_at    = config.get("disabledAt")

            total_checked += 1

            if status == "ENABLED":
                compliant += 1
                result_status = "COMPLIANT"
                evidence = (
                    f"Automated sensitive data discovery is ENABLED "
                    f"in region {region}. "
                    f"First enabled: {first_enabled}. "
                    f"Last updated: {last_updated}. "
                    "Macie continuously samples S3 objects and builds "
                    "sensitivity profiles for your data estate."
                )
            else:
                non_compliant += 1
                result_status = "NON_COMPLIANT"
                disabled_note = (
                    f" Disabled at: {disabled_at}." if disabled_at else ""
                )
                evidence = (
                    f"Automated sensitive data discovery is DISABLED "
                    f"in region {region}.{disabled_note} "
                    "Enable it to allow Macie to continuously discover "
                    "sensitive data across your S3 buckets."
                )

            results.append(_row(
                account_id, region, status,
                resource_arn, status, result_status, evidence,
            ))

        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A",
                resource_arn, "N/A", "SKIPPED",
                f"API call failed: {code}",
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, discovery_status,
         resource_arn, macie_status, status, evidence):
    return {
        "Account":                  account,
        "Region":                   region,
        "AutoDiscoveryStatus":      discovery_status,
        "ResourceArn":              resource_arn,
        "MacieStatus":              macie_status,
        "Status":                   status,
        "Evidence":                 evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"macie_automated_sensitive_data_discovery_enabled_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "AutoDiscoveryStatus",
        "ResourceArn", "MacieStatus", "Status", "Evidence",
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
        description="Check: Macie automated sensitive data discovery is enabled"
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