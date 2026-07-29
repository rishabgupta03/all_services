#!/usr/bin/env python3
"""
CONTROL : AWS Account Has Distinct Security, Billing and Operations Contact Details
          — Different from Each Other and from the Root/Primary Contact

LOGIC   : Four contacts are fetched:
            1. Primary (root) contact    — get_contact_information()
            2. BILLING alternate         — get_alternate_contact(BILLING)
            3. OPERATIONS alternate      — get_alternate_contact(OPERATIONS)
            4. SECURITY alternate        — get_alternate_contact(SECURITY)

          TWO-LAYER EVALUATION per contact pair:
            Layer 1 — Existence & Completeness
              Each contact must exist and have name, email, phone populated.
              Missing or blank → NON_COMPLIANT immediately.

            Layer 2 — Distinctness
              Email, Phone, and Name must be UNIQUE across all 4 contacts.
              If any two contacts share the same email / phone / name → NON_COMPLIANT.

          This is a GLOBAL service — no region loop needed.
          Total checked = 4 (one per contact type) + distinctness as a 5th summary row.
"""

import boto3
import argparse
import csv
from itertools import combinations
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="account-distinct-contacts-audit"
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

def _blank(value) -> bool:
    """True if value is None, empty, or whitespace only."""
    return not value or not str(value).strip()


def _norm(value: str) -> str:
    """Normalize for comparison — lowercase and strip whitespace."""
    return str(value).strip().lower() if value else ""


def _check_completeness(fields: dict, required: list) -> list:
    """Return list of field names that are missing or blank."""
    return [f for f in required if _blank(fields.get(f))]


def fetch_primary_contact(client) -> dict:
    """
    Fetch primary contact and normalize into a flat dict with keys:
    Name, Email, Phone.
    Raises ClientError on failure.
    """
    raw = client.get_contact_information().get("ContactInformation", {})
    return {
        "Name":  raw.get("FullName", "").strip(),
        "Email": raw.get("Email", "").strip(),
        "Phone": raw.get("PhoneNumber", "").strip(),
        "raw":   raw,
    }


def fetch_alternate_contact(client, contact_type: str) -> dict:
    """
    Fetch alternate contact and normalize into a flat dict with keys:
    Name, Email, Phone, Title.
    Raises ClientError on failure (including ResourceNotFoundException).
    """
    raw = client.get_alternate_contact(
        AlternateContactType=contact_type
    ).get("AlternateContact", {})
    return {
        "Name":  raw.get("Name", "").strip(),
        "Email": raw.get("EmailAddress", "").strip(),
        "Phone": raw.get("PhoneNumber", "").strip(),
        "Title": raw.get("Title", "").strip(),
        "raw":   raw,
    }


def evaluate_completeness(
    label: str,
    contact: dict,
    account_id: str,
) -> tuple[bool, str, str]:
    """
    Check that a contact has all required fields filled.
    Returns (is_complete, resource_id, evidence).
    """
    resource_id = f"arn:aws:account::{account_id}:contact/{label.lower()}"
    required    = ["Name", "Email", "Phone"]
    missing     = _check_completeness(contact, required)

    name  = contact.get("Name", "")
    email = contact.get("Email", "")
    phone = contact.get("Phone", "")

    if missing:
        return False, resource_id, (
            f"[NON_COMPLIANT] [{label} CONTACT INCOMPLETE] "
            f"{label.title()} contact exists but required fields are missing or blank: "
            f"{', '.join(missing)}. "
            f"Present — Name: '{name}', Email: '{email}', Phone: '{phone}'. "
            f"FIX: Go to AWS Console → Account Settings → "
            f"{'Primary Contact' if label == 'PRIMARY' else 'Alternate Contacts → ' + label.title()} "
            f"and populate all required fields."
        )

    return True, resource_id, (
        f"[COMPLIANT] [{label} CONTACT COMPLETE] "
        f"{label.title()} contact is fully populated — "
        f"Name: '{name}', Email: '{email}', Phone: '{phone}'."
    )


def evaluate_distinctness(contacts: dict, account_id: str) -> tuple[str, str, str]:
    """
    Compare all contact pairs for shared Email, Phone, or Name.
    contacts = { "PRIMARY": {Name, Email, Phone}, "BILLING": {...}, ... }
    Returns (status, resource_id, evidence).
    """
    resource_id = f"arn:aws:account::{account_id}:contact/distinctness-check"
    labels      = list(contacts.keys())
    violations  = []
    checks_done = []

    for a, b in combinations(labels, 2):
        ca = contacts[a]
        cb = contacts[b]

        # Compare Email
        ea, eb = _norm(ca.get("Email")), _norm(cb.get("Email"))
        if ea and eb and ea == eb:
            violations.append(
                f"{a} and {b} share the same Email ('{ca.get('Email')}') — "
                f"each contact must have a unique email address dedicated to that function"
            )

        # Compare Phone
        pa, pb = _norm(ca.get("Phone")), _norm(cb.get("Phone"))
        if pa and pb and pa == pb:
            violations.append(
                f"{a} and {b} share the same Phone ('{ca.get('Phone')}') — "
                f"each contact should have a distinct phone number"
            )

        # Compare Name
        na, nb = _norm(ca.get("Name")), _norm(cb.get("Name"))
        if na and nb and na == nb:
            violations.append(
                f"{a} and {b} share the same Name ('{ca.get('Name')}') — "
                f"the same person handling multiple contact roles defeats the purpose "
                f"of having separate contacts"
            )

        checks_done.append(f"{a} vs {b}")

    if violations:
        return (
            "NON_COMPLIANT",
            resource_id,
            (
                f"[NON_COMPLIANT] [CONTACTS NOT DISTINCT] "
                f"Checked pairs: [{', '.join(checks_done)}]. "
                f"Found {len(violations)} distinctness violation(s): "
                f"{' | '.join(violations)}. "
                f"FIX: Assign a unique person/email/phone for each contact type. "
                f"Security contact → security team. "
                f"Billing contact → finance team. "
                f"Operations contact → ops/devops team. "
                f"Primary contact → account owner/root. "
                f"None of these should share contact details."
            ),
        )

    # Build compliant summary showing all pairs checked
    pair_summary = " | ".join(
        f"{a} vs {b}: Email ✓ Phone ✓ Name ✓"
        for a, b in combinations(labels, 2)
    )
    return (
        "COMPLIANT",
        resource_id,
        (
            f"[COMPLIANT] [ALL CONTACTS DISTINCT] "
            f"All 4 contacts have unique Email, Phone, and Name. "
            f"Pairs verified: [{pair_summary}]. "
            f"Each contact role is handled by a different person/team as required."
        ),
    )

# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    client = session.client("account", region_name="us-east-1")

    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    # Stores successfully fetched contacts for distinctness check
    fetched_contacts = {}
    fetch_failed     = []

    # ── FETCH + COMPLETENESS: Primary ────────────────────────────────────────
    total_checked += 1
    try:
        primary = fetch_primary_contact(client)
        is_complete, rid, evidence = evaluate_completeness(
            "PRIMARY", primary, account_id
        )
        if is_complete:
            compliant += 1
            fetched_contacts["PRIMARY"] = primary
        else:
            non_compliant += 1
            fetch_failed.append("PRIMARY")
        results.append({
            "Account": account_id, "Region": "GLOBAL",
            "ContactType": "PRIMARY", "ResourceId": rid,
            "CheckLayer": "COMPLETENESS", "Status": "COMPLIANT" if is_complete else "NON_COMPLIANT",
            "Evidence": evidence,
        })

    except ClientError as e:
        code = e.response["Error"]["Code"]
        skipped += 1
        fetch_failed.append("PRIMARY")
        results.append({
            "Account": account_id, "Region": "GLOBAL",
            "ContactType": "PRIMARY",
            "ResourceId": f"arn:aws:account::{account_id}:contact/primary",
            "CheckLayer": "COMPLETENESS", "Status": "SKIPPED",
            "Evidence": (
                f"{'Access denied' if code in ('AccessDenied','AuthorizationError') else 'Unexpected error'} "
                f"reading primary contact ({code}). "
                f"Ensure audit role has account:GetContactInformation permission."
            ),
        })

    # ── FETCH + COMPLETENESS: Alternate Contacts ──────────────────────────────
    alt_purpose = {
        "BILLING":    "finance/billing team — receives invoice and cost alerts",
        "OPERATIONS": "ops/devops team — receives service and operational notifications",
        "SECURITY":   "security team — receives GuardDuty, Access Analyzer, and security alerts",
    }

    for contact_type in ("BILLING", "OPERATIONS", "SECURITY"):
        total_checked += 1
        resource_id = f"arn:aws:account::{account_id}:contact/{contact_type.lower()}"

        try:
            contact = fetch_alternate_contact(client, contact_type)
            is_complete, rid, evidence = evaluate_completeness(
                contact_type, contact, account_id
            )
            if is_complete:
                compliant += 1
                fetched_contacts[contact_type] = contact
            else:
                non_compliant += 1
                fetch_failed.append(contact_type)
            results.append({
                "Account": account_id, "Region": "GLOBAL",
                "ContactType": contact_type, "ResourceId": rid,
                "CheckLayer": "COMPLETENESS",
                "Status": "COMPLIANT" if is_complete else "NON_COMPLIANT",
                "Evidence": evidence,
            })

        except ClientError as e:
            code = e.response["Error"]["Code"]

            if code == "ResourceNotFoundException":
                non_compliant += 1
                fetch_failed.append(contact_type)
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "CheckLayer": "COMPLETENESS", "Status": "NON_COMPLIANT",
                    "Evidence": (
                        f"[NON_COMPLIANT] [{contact_type} CONTACT MISSING] "
                        f"No {contact_type.title()} alternate contact has been configured. "
                        f"This contact should be assigned to the {alt_purpose[contact_type]}. "
                        f"FIX: AWS Console → Account menu (top-right) → Account "
                        f"→ Alternate Contacts → Add {contact_type.title()} contact."
                    ),
                })

            elif code in ("AccessDenied", "AuthorizationError"):
                skipped += 1
                fetch_failed.append(contact_type)
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "CheckLayer": "COMPLETENESS", "Status": "SKIPPED",
                    "Evidence": (
                        f"Access denied reading {contact_type} alternate contact ({code}). "
                        f"Ensure audit role has account:GetAlternateContact permission."
                    ),
                })

            else:
                skipped += 1
                fetch_failed.append(contact_type)
                results.append({
                    "Account": account_id, "Region": "GLOBAL",
                    "ContactType": contact_type, "ResourceId": resource_id,
                    "CheckLayer": "COMPLETENESS", "Status": "SKIPPED",
                    "Evidence": (
                        f"Unexpected error reading {contact_type} alternate contact "
                        f"({code}) — skipped."
                    ),
                })

    # ── LAYER 2: Distinctness check (only if all 4 contacts fetched) ──────────
    total_checked += 1

    if fetch_failed:
        # Cannot do distinctness check if any contact is missing/skipped
        skipped += 1
        results.append({
            "Account": account_id, "Region": "GLOBAL",
            "ContactType": "ALL",
            "ResourceId": f"arn:aws:account::{account_id}:contact/distinctness-check",
            "CheckLayer": "DISTINCTNESS", "Status": "SKIPPED",
            "Evidence": (
                f"Distinctness check skipped because the following contacts could not be "
                f"retrieved or are incomplete: {', '.join(fetch_failed)}. "
                f"Fix the completeness issues above first, then re-run to verify distinctness."
            ),
        })
    else:
        status, rid, evidence = evaluate_distinctness(fetched_contacts, account_id)
        if status == "COMPLIANT":
            compliant += 1
        else:
            non_compliant += 1
        results.append({
            "Account": account_id, "Region": "GLOBAL",
            "ContactType": "ALL", "ResourceId": rid,
            "CheckLayer": "DISTINCTNESS", "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename   = f"aws_account_distinct_contacts_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ContactType", "CheckLayer",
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
        description="AWS Account Distinct Contact Details - Audit"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n====================================================")
    print("  CONTROL : AWS Account Has Distinct Contact Details")
    print(f"  ACCOUNT : {account_id}")
    print("  SCOPE   : GLOBAL (Primary + Billing + Operations + Security)")
    print("====================================================")

    results, total, compliant, non_compliant, skipped = check_control(session, account_id)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print("  SUMMARY")
    print("====================================================")
    print(f"  Control        : AWS Account Has Distinct Contact Details")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total}  (4 completeness + 1 distinctness)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Generated  : {csv_file}")
    print("====================================================\n")

if __name__ == "__main__":
    main()