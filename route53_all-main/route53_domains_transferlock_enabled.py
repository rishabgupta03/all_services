#!/usr/bin/env python3
"""
Control   : Route 53 Registered Domain has Transfer Lock Enabled
Service   : Amazon Route 53 Domains
Scope     : Global - Route 53 Domains is a single-region API, only reachable
            via the us-east-1 endpoint regardless of where the domain's
            hosted zone or resources actually live. No region looping needed.

Logic:
  - Transfer lock is NOT a simple boolean field in get_domain_detail(). It is
    represented as an EPP status code in the "StatusList" array. The relevant
    code is:
        clientTransferProhibited
    This is the registrar-level lock that prevents the domain from being
    transferred to another registrar without first being explicitly removed.
  - "serverTransferProhibited" (registry-level, rarer, usually only for
    certain premium/legal-hold domains) also satisfies the intent of the
    control and is treated as compliant if present, since it blocks transfer
    even more strongly than the client-level lock.
  - A domain is COMPLIANT if StatusList contains clientTransferProhibited
    and/or serverTransferProhibited.
  - A domain is NON_COMPLIANT if neither status is present - it can be
    transferred away without any lock-based protection.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Route 53 Domain has Transfer Lock Enabled"
ROUTE53_DOMAINS_REGION = "us-east-1"  # Route 53 Domains API is only available here

TRANSFER_LOCK_STATUSES = {"clientTransferProhibited", "serverTransferProhibited"}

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
    }
    return reasons.get(code, f"AWS error ({code})")


def get_active_lock_statuses(status_list) -> set:
    """Return the subset of TRANSFER_LOCK_STATUSES present on this domain."""
    present = {s.strip() for s in (status_list or [])}
    return present & TRANSFER_LOCK_STATUSES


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

        try:
            detail = client.get_domain_detail(DomainName=domain_name)
            status_list = detail.get("StatusList", [])
            active_locks = get_active_lock_statuses(status_list)

            if active_locks:
                compliant += 1
                results.append({
                    "DomainName": domain_name,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": f"Transfer lock active: {', '.join(sorted(active_locks))}",
                })
            else:
                non_compliant += 1
                shown_statuses = ", ".join(status_list) if status_list else "none"
                results.append({
                    "DomainName": domain_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": f"No transfer lock status present - domain can be transferred. Current status(es): {shown_statuses}",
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
    filename = f"route53_transfer_lock_check_{account_id}.csv"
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