#!/usr/bin/env python3
"""
Control   : Route 53 Registered Domain has Admin Contact Privacy Protection Enabled
Service   : Amazon Route 53 Domains
Scope     : Global - Route 53 Domains is a single-region API, only reachable
            via the us-east-1 endpoint regardless of where the domain's
            hosted zone or resources actually live. No region looping needed.

Logic:
  1. list_domains() to get every domain registered in this account.
  2. get_domain_detail(DomainName=...) for each domain to read AdminPrivacy.
  3. AdminPrivacy == True  -> COMPLIANT
     AdminPrivacy == False -> NON_COMPLIANT (admin contact PII exposed in WHOIS)
  4. Some TLDs (e.g. several ccTLDs like .ca, .de, .uk, .eu) do not support
     privacy protection at all - the registrar/registry enforces public
     WHOIS by policy. For these, AdminPrivacy is not meaningful, so they are
     marked SKIPPED rather than NON_COMPLIANT, to avoid false negatives.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Route 53 Domain has Admin Contact Privacy Protection Enabled"
ROUTE53_DOMAINS_REGION = "us-east-1"  # Route 53 Domains API is only available here

# TLDs known to NOT support WHOIS privacy protection (registry/ICANN policy).
# Not exhaustive - extend as needed for your domain portfolio.
PRIVACY_UNSUPPORTED_TLDS = {
    "ca", "de", "eu", "uk", "co.uk", "org.uk", "fr", "nl", "ru", "us", "br",
}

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
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "InvalidInput": "Invalid domain name or request",
        "UnsupportedTLD": "Privacy protection not supported for this TLD",
    }
    return reasons.get(code, f"AWS error ({code})")


def get_tld(domain_name: str) -> str:
    """Best-effort TLD extraction (handles simple two-part TLDs like co.uk)."""
    parts = domain_name.lower().strip(".").split(".")
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in PRIVACY_UNSUPPORTED_TLDS:
        return f"{parts[-2]}.{parts[-1]}"
    return parts[-1] if parts else ""


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    client = session.client("route53domains", region_name=ROUTE53_DOMAINS_REGION)

    try:
        domains = []
        paginator = client.get_paginator("list_domains")
        for page in paginator.paginate():
            domains.extend(page.get("Domains", []))
    except (ClientError, EndpointConnectionError) as e:
        print(f"ERROR: Unable to list Route 53 registered domains - "
              f"{classify_client_error(e) if isinstance(e, ClientError) else 'endpoint unreachable'}")
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\nRegistered Domains Found: {len(domains)}\n")

    for domain in tqdm(domains, desc="Checking Domains"):
        domain_name = domain.get("DomainName", "N/A")
        total_checked += 1
        resource_arn = f"arn:aws:route53domains::{account_id}:domain/{domain_name}"
        tld = get_tld(domain_name)

        try:
            detail = client.get_domain_detail(DomainName=domain_name)
            admin_privacy = detail.get("AdminPrivacy", False)

            if tld in PRIVACY_UNSUPPORTED_TLDS:
                skipped += 1
                results.append({
                    "DomainName": domain_name,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"TLD '.{tld}' does not support WHOIS privacy protection (registry policy) - control not applicable",
                })
                continue

            if admin_privacy:
                compliant += 1
                results.append({
                    "DomainName": domain_name,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": "Admin contact privacy protection is enabled",
                })
            else:
                non_compliant += 1
                results.append({
                    "DomainName": domain_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "Admin contact privacy protection is disabled - admin contact PII is publicly visible in WHOIS",
                })

        except ClientError as e:
            skipped += 1
            results.append({
                "DomainName": domain_name,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"route53_admin_privacy_check_{account_id}.csv"
    fieldnames = ["Account", "DomainName", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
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