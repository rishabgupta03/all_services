#!/usr/bin/env python3
"""
CONTROL : AWS Account Contact Information Is Current
LOGIC   : Checks that the AWS account has all 4 contacts properly set:
          1. Primary Contact   — account owner name, email, phone, address
          2. BILLING contact   — alternate contact for billing alerts
          3. OPERATIONS contact — alternate contact for operational notifications
          4. SECURITY contact  — alternate contact for security findings/alerts
          Each contact is checked for completeness — name, email, phone must be present.
          Missing contact or empty fields → NON_COMPLIANT.
          This is a GLOBAL service — no region loop needed.
"""

import boto3
import argparse
import csv
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="account-contact-audit"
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
# REGIONS (kept for framework consistency; account is global)
# ==================================================

def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]

# ==================================================
# HELPERS
# ==================================================

def _is_blank(value) -> bool:
    """True if value is None, empty string, or whitespace only."""
    return not value or not str(value).strip()


def _check_fields(contact_data: dict, required_fields: list) -> list:
    """
    Returns list of missing or empty field names from contact_data.
    """
    missing = []
    for field in required_fields:
        if _is_blank(contact_data.get(field)):
            missing.append(field)
    return missing


def evaluate_primary_contact(contact: dict, account_id: str) -> tuple[str, str, str]:
    """
    Evaluate primary contact completeness.
    Required fields: FullName, Email, PhoneNumber, AddressLine1, City, CountryCode
    Returns (status, resource_id, evidence)
    """
    required = ["FullName", "Email", "PhoneNumber", "AddressLine1", "City", "CountryCode"]
    missing  = _check_fields(contact, required)

    name   = contact.get("FullName", "").strip()
    email  = contact.get("Email", "").strip()
    phone  = contact.get("PhoneNumber", "").strip()
    city   = contact.get("City", "").strip()
    country = contact.get("CountryCode", "").strip()

    if missing:
        return (
            "NON_COMPLIANT",
            f"arn:aws:account::{account_id}:contact/primary",
            (
                f"[NON_COMPLIANT] [PRIMARY CONTACT INCOMPLETE] Primary account contact "
                f"exists but the following required fields are missing or empty: "
                f"{', '.join(missing)}. "
                f"Present fields — Name: '{name}', Email: '{email}', Phone: '{phone}', "
                f"City: '{city}', Country: '{country}'. "
                f"FIX: Go to AWS Console → Account Settings → Edit primary contact "
                f"and fill in all required fields."
            ),
        )

    return (
        "COMPLIANT",
        f"arn:aws:account::{account_id}:contact/primary",
        (
            f"[COMPLIANT] [PRIMARY CONTACT SET] Primary account contact is fully populated. "
            f"Name: '{name}', Email: '{email}', Phone: '{phone}', "
            f"City: '{city}', Country: '{country}'."
        ),
    )


def evaluate_alternate_contact(
    contact_type: str,
    contact: dict,
    account_id: str
) -> tuple[str, str, str]:
    """
    Evaluate alternate contact (BILLING / OPERATIONS / SECURITY) completeness.
    Required fields: Name, EmailAddress, PhoneNumber, Title
    Returns (status, resource_id, evidence)
    """
    resource_id = f"arn:aws:account::{account_id}:contact/{contact_type.lower()}"
    required    = ["Name", "EmailAddress", "PhoneNumber", "Title"]
    missing     = _check_fields(contact, required)

    name   = contact.get("Name", "").strip()
    email  = contact.get("EmailAddress", "").strip()
    phone  = contact.get("PhoneNumber", "").strip()
    title  = contact.get("Title", "").strip()

    purpose = {
        "BILLING":    "receives billing alerts and invoice notifications",
        "OPERATIONS": "receives operational notifications and service alerts",
        "SECURITY":   "receives security findings, GuardDuty alerts, and Access Analyzer notifications",
    }.get(contact_type, "receives account notifications")

    if missing:
        return (
            "NON_COMPLIANT",
            resource_id,
            (
                f"[NON_COMPLIANT] [{contact_type} CONTACT INCOMPLETE] {contact_type.title()} "
                f"alternate contact exists but the following required fields are missing or empty: "
                f"{', '.join(missing)}. "
                f"Present fields — Name: '{name}', Email: '{email}', "
                f"Phone: '{phone}', Title: '{title}'. "
                f"The {contact_type.lower()} contact {purpose}. "
                f"FIX: Go to AWS Console → Account Settings → Alternate Contacts "
                f"→ Edit {contact_type.title()} contact and fill in all required fields."
            ),
        )

    return (
        "COMPLIANT",
        resource_id,
        (
            f"[COMPLIANT] [{contact_type} CONTACT SET] {contact_type.title()} alternate "
            f"contact is fully populated. Name: '{name}', Email: '{email}', "
            f"Phone: '{phone}', Title: '{title}'. "
            f"This contact {purpose}."
        ),
    )

# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    # Account API is global — us-east-1 endpoint
    client = session.client("account", region_name="us-east-1")

    results        = []
    total_checked  = 0
    compliant      = 0
    non_compliant  = 0
    skipped        = 0

    # ── CHECK 1: Primary Contact ──────────────────────────────────────────────
    total_checked += 1
    try:
        primary = client.get_contact_information().get("ContactInformation", {})
        status, resource_id, evidence = evaluate_primary_contact(primary, account_id)
        if status == "COMPLIANT":
            compliant += 1
        else:
            non_compliant += 1
        results.append({
            "Account": account_id, "Region": "GLOBAL",
            "ContactType": "PRIMARY", "ResourceId": resource_id,
            "Status": status, "Evidence": evidence,
        })
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "AuthorizationError"):
            skipped += 1
            results.append({
                "Account": account_id, "Region": "GLOBAL",
                "ContactType": "PRIMARY",
                "ResourceId": f"arn:aws:account::{account_id}:contact/primary",
                "Status": "SKIPPED",
                "Evidence": (
                    f"Access denied reading primary contact ({code}). "
                    f"Ensure audit role has account:GetContactInformation permission."
                ),
            })
        else:
            skipped += 1
            results.append({
                "Account": account_id, "Region": "GLOBAL",
                "ContactType": "PRIMARY",
                "ResourceId": f"arn:aws:account::{account_id}:contact/primary",
                "Status": "SKIPPED",
                "Evidence": f"Unexpected error reading primary contact ({code}) — skipped.",
            })

    # ── CHECK 2,3,4: Alternate Contacts (BILLING, OPERATIONS, SECURITY) ───────
    for contact_type in ("BILLING", "OPERATIONS", "SECURITY"):
        total_checked += 1
        resource_id = f"arn:aws:account::{account_id}:contact/{contact_type.lower()}"

        try:
            response = client.get_alternate_contact(AlternateContactType=contact_type)
            contact  = response.get("AlternateContact", {})
            status, resource_id, evidence = evaluate_alternate_contact(
                contact_type, contact, account_id
            )
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1
            results.append({
                "Account": account_id, "Region": "GLOBAL",
                "ContactType": contact_type, "ResourceId": resource_id,
                "Status": status, "Evidence": evidence,
            })

        except ClientError as e:
            code = e.response["Error"]["Code"]

            if code == "ResourceNotFoundException":
                # Contact was never set — this is NON_COMPLIANT not a skip
                non_compliant += 1
                purpose = {
                    "BILLING":    "billing alerts and invoice notifications",
                    "OPERATIONS": "operational notifications and service alerts",
                    "SECURITY":   "security findings, GuardDuty alerts, and Access Analyzer notifications",
                }.get(contact_type, "account notifications")
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "Status": "NON_COMPLIANT",
                    "Evidence": (
                        f"[NON_COMPLIANT] [{contact_type} CONTACT MISSING] No {contact_type.title()} "
                        f"alternate contact has been configured for this account. "
                        f"This contact is required to receive {purpose}. "
                        f"Without it, critical notifications may go unnoticed. "
                        f"FIX: Go to AWS Console → top-right account menu → Account "
                        f"→ Alternate Contacts → Add {contact_type.title()} contact "
                        f"with name, email, phone, and title."
                    ),
                })

            elif code in ("AccessDenied", "AuthorizationError"):
                skipped += 1
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "Status": "SKIPPED",
                    "Evidence": (
                        f"Access denied reading {contact_type} alternate contact ({code}). "
                        f"Ensure audit role has account:GetAlternateContact permission."
                    ),
                })

            else:
                skipped += 1
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "Status": "SKIPPED",
                    "Evidence": (
                        f"Unexpected error reading {contact_type} alternate contact "
                        f"({code}) — skipped."
                    ),
                })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename   = f"aws_account_contact_information_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ContactType",
        "ResourceId", "Status", "Evidence"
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
        description="AWS Account Contact Information Is Current - Audit"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n====================================================")
    print("  CONTROL : AWS Account Contact Information Is Current")
    print(f"  ACCOUNT : {account_id}")
    print("  SCOPE   : GLOBAL (Primary + 3 Alternate Contacts)")
    print("====================================================")

    results, total, compliant, non_compliant, skipped = check_control(session, account_id)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print("  SUMMARY")
    print("====================================================")
    print(f"  Control        : AWS Account Contact Information Is Current")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total}  (Primary + Billing + Operations + Security)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Generated  : {csv_file}")
    print("====================================================\n")

if __name__ == "__main__":
    main()