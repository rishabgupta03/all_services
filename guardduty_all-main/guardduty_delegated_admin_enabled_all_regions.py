#!/usr/bin/env python3
"""
Control: GuardDuty Has a Delegated Administrator Configured AND Is Enabled
         in All Regions with Organization Auto-Enable Turned On
This is an Organizations-wide control with two parts that must BOTH hold:
  1. A GuardDuty delegated administrator is registered for the AWS
     Organization (org-wide, checked once - not per region).
  2. In EVERY enabled region, GuardDuty's organization configuration has
     AutoEnableOrganizationMembers set to "ALL", so every current and
     future member account is automatically enrolled in GuardDuty.

Must be run with credentials from the Organizations MANAGEMENT account or
the GuardDuty DELEGATED ADMINISTRATOR account - delegated-admin lookups and
get_organization_configuration calls will fail/be empty from any other account.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "GuardDuty Delegated Admin + Org-Wide Auto-Enable"
GUARDDUTY_SERVICE_PRINCIPAL = "guardduty.amazonaws.com"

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
        "AccessDeniedException": "Access denied - this check must run from the management or delegated admin account",
        "UnrecognizedClientException": "Invalid credentials for this region",
        "AWSOrganizationsNotInUseException": "AWS Organizations is not in use for this account",
        "AccountNotRegisteredException": "This account is not registered as the GuardDuty delegated administrator",
        "BadRequestException": "Invalid request sent to the API",
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
    }
    return reasons.get(code, f"AWS error: {code}")


def get_delegated_admin_status(org_client):
    """
    Org-wide check (not per-region): is a GuardDuty delegated administrator registered?
    Returns (is_configured: bool or None, evidence: str)
    None indicates the check itself could not be completed (caller should SKIP).
    """
    response = org_client.list_delegated_administrators(
        ServicePrincipal=GUARDDUTY_SERVICE_PRINCIPAL
    )
    admins = response.get("DelegatedAdministrators", [])

    if admins:
        admin_id = admins[0].get("Id", "Unknown")
        return True, f"Delegated administrator configured: {admin_id}"

    return False, "No GuardDuty delegated administrator is registered for this Organization"


def evaluate_region_auto_enable(gd_client, detector_id):
    """
    Per-region check: is organization auto-enable set to ALL members?
    Returns (status, evidence, auto_enable_value)
    """
    org_config = gd_client.describe_organization_configuration(DetectorId=detector_id)
    auto_enable_value = org_config.get("AutoEnableOrganizationMembers", "NONE")

    if auto_enable_value == "ALL":
        return (
            "COMPLIANT",
            "Organization auto-enable is set to ALL - every current and future member is auto-enrolled",
            auto_enable_value,
        )

    if auto_enable_value == "NEW":
        return (
            "NON_COMPLIANT",
            "Organization auto-enable is set to NEW only - existing member accounts are not auto-enrolled",
            auto_enable_value,
        )

    return (
        "NON_COMPLIANT",
        f"Organization auto-enable is '{auto_enable_value}' - member accounts are not auto-enrolled",
        auto_enable_value,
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

    # --- Part 1: org-wide delegated admin check (done once, not per region) ---
    print("\nChecking GuardDuty delegated administrator configuration (org-wide)...")
    try:
        org_client = session.client("organizations", region_name="us-east-1")
        delegated_admin_ok, delegated_admin_evidence = get_delegated_admin_status(org_client)
    except ClientError as e:
        delegated_admin_ok = None
        delegated_admin_evidence = classify_error(e)

    total_checked += 1
    if delegated_admin_ok is True:
        compliant += 1
        delegated_admin_status = "COMPLIANT"
    elif delegated_admin_ok is False:
        non_compliant += 1
        delegated_admin_status = "NON_COMPLIANT"
    else:
        skipped += 1
        delegated_admin_status = "SKIPPED"

    results.append({
        "Account": account_id,
        "Region": "GLOBAL",
        "DetectorId": "N/A",
        "CheckType": "DelegatedAdministrator",
        "Status": delegated_admin_status,
        "Evidence": delegated_admin_evidence,
    })

    # --- Part 2: per-region organization auto-enable check ---
    print(f"Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            gd_client = session.client("guardduty", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            total_checked += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "CheckType": "OrgAutoEnable",
                "Status": "SKIPPED",
                "Evidence": f"Could not create client: {e}",
            })
            continue

        try:
            detector_resp = gd_client.list_detectors()
            detector_ids = detector_resp.get("DetectorIds", [])
        except ClientError as e:
            skipped += 1
            total_checked += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "CheckType": "OrgAutoEnable",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not detector_ids:
            total_checked += 1
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "CheckType": "OrgAutoEnable",
                "Status": "NON_COMPLIANT",
                "Evidence": "GuardDuty is not enabled in this region (no detector found)",
            })
            continue

        for detector_id in detector_ids:
            total_checked += 1
            try:
                status, evidence, _ = evaluate_region_auto_enable(gd_client, detector_id)
            except ClientError as e:
                status = "SKIPPED"
                evidence = classify_error(e)
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating org configuration: {e}"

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
                "CheckType": "OrgAutoEnable",
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"guardduty_delegated_admin_autoenable_control_{account_id}.csv"
    fieldnames = ["Account", "Region", "DetectorId", "CheckType", "Status", "Evidence"]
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
        description="GuardDuty Delegated Admin + Org-Wide Auto-Enable Control"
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