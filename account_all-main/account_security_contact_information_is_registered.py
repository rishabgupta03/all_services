#!/usr/bin/env python3
"""
Control : AWS account has security alternate contact registered
Service : AWS Account Management (global)
Standard: AWS Security Best Practices
"""

import argparse
import csv
import os
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME   = "AWS Account Has Security Alternate Contact Registered"
CSV_BASENAME   = "check_security_alternate_contact"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn: str | None = None) -> boto3.Session:
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id     = creds["AccessKeyId"],
            aws_secret_access_key = creds["SecretAccessKey"],
            aws_session_token     = creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session: boto3.Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# CONTROL LOGIC  (global service — no region loop)
# ==================================================

def _err_code(exc: ClientError) -> str:
    """Extract the short error code from a ClientError."""
    return exc.response["Error"]["Code"]


def check_security_alternate_contact(session: boto3.Session) -> tuple:
    """
    Check whether the SECURITY alternate contact is registered on the account.

    AWS Account Management API: get_alternate_contact(AlternateContactType='SECURITY')
    The API is only available in us-east-1 for the management/standalone account.

    Returns
    -------
    results        : list[dict]
    total_checked  : int
    compliant      : int
    non_compliant  : int
    skipped        : int
    """
    account_id    = get_account_id(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    # Account Management is a global service; endpoint lives in us-east-1
    client = session.client("account", region_name="us-east-1")

    # Wrap in tqdm so the caller sees a visible "resource" tick even for 1 item
    resources = ["SECURITY"]          # extendable to BILLING / OPERATIONS if needed
    for contact_type in tqdm(resources, desc="Checking Alternate Contacts"):
        total_checked += 1
        resource_id  = f"alternate-contact/{contact_type.lower()}"
        resource_arn = f"arn:aws:account::{account_id}:account"

        try:
            response = client.get_alternate_contact(
                AlternateContactType=contact_type
            )
            contact  = response.get("AlternateContact", {})
            name     = contact.get("Name", "").strip()
            email    = contact.get("EmailAddress", "").strip()
            phone    = contact.get("PhoneNumber", "").strip()
            title    = contact.get("Title", "").strip()

            # All four fields must be non-empty for a fully registered contact
            missing = [f for f, v in
                       [("Name", name), ("Email", email),
                        ("Phone", phone), ("Title", title)] if not v]

            if not missing:
                status   = "COMPLIANT"
                evidence = (
                    f"Security alternate contact registered — "
                    f"Name: {name}, Email: {email}, "
                    f"Phone: {phone}, Title: {title}"
                )
                compliant += 1
            else:
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Security alternate contact exists but missing fields: "
                    f"{', '.join(missing)}"
                )
                non_compliant += 1

        except ClientError as exc:
            code = _err_code(exc)

            if code == "ResourceNotFoundException":
                # Contact simply not set — definitively non-compliant
                status        = "NON_COMPLIANT"
                evidence      = "No security alternate contact is registered on this account."
                non_compliant += 1

            elif code in ("AccessDeniedException", "UnauthorizedException",
                          "AuthFailure"):
                status   = "SKIPPED"
                evidence = f"Access denied when reading alternate contact ({code})."
                skipped += 1

            else:
                # Unexpected error — skip rather than misclassify
                status   = "SKIPPED"
                evidence = f"Unexpected API error: {code}"
                skipped += 1

        results.append({
            "AccountId"  : account_id,
            "Region"     : "global",
            "ResourceId" : resource_id,
            "ResourceArn": resource_arn,
            "Status"     : status,
            "Evidence"   : evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results: list, account_id: str, output_dir: str = ".") -> str:
    os.makedirs(output_dir, exist_ok=True)
    filename = os.path.join(
        output_dir,
        f"{CSV_BASENAME}_{account_id}.csv"
    )
    fieldnames = ["AccountId", "Region", "ResourceId", "ResourceArn",
                  "Status", "Evidence"]
    with open(filename, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description=CONTROL_NAME
    )
    parser.add_argument("-R", "--role-arn",
                        help="IAM Role ARN to assume (optional)")
    parser.add_argument("-o", "--output-dir", default=".",
                        help="Directory to write CSV (default: current dir)")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n" + "=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print(f"  SCOPE   : Global (AWS Account Management)")
    print("=" * 60 + "\n")

    results, total_checked, compliant, non_compliant, skipped = \
        check_security_alternate_contact(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_path = write_csv(results, account_id, args.output_dir)

    print("\n" + "=" * 60)
    print(f"  CONTROL       : {CONTROL_NAME}")
    print(f"  ACCOUNT       : {account_id}")
    print(f"  TOTAL CHECKED : {total_checked}")
    print(f"  COMPLIANT     : {compliant}")
    print(f"  NON-COMPLIANT : {non_compliant}")
    print(f"  SKIPPED       : {skipped}")
    print(f"  OVERALL       : {overall}")
    print(f"  CSV GENERATED : {csv_path}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()