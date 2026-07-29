#!/usr/bin/env python3
"""
Control: ACM certificate expires in more than the configured threshold of
days.
Only ISSUED certificates are meaningfully evaluated for expiry; certificates
in other states (PENDING_VALIDATION, EXPIRED, REVOKED, etc.) are SKIPPED
with their actual status noted, since "days until expiry" is not the
relevant question for those. Threshold is CLI-configurable rather than
hardcoded, since the desired warning window is a policy decision.
"""

import argparse
import csv
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "ACM Certificate Expires In More Than The Configured Threshold Of Days"
DEFAULT_THRESHOLD_DAYS = 30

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
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "ResourceNotFoundException": "Certificate not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def evaluate_certificate(cert_detail, threshold_days):
    """Return (status, evidence) for one ACM certificate's expiry."""
    status_field = cert_detail.get("Status", "UNKNOWN")
    domain = cert_detail.get("DomainName", "N/A")

    if status_field != "ISSUED":
        return "SKIPPED", f"Certificate for '{domain}' has status {status_field} - expiry threshold check not applicable"

    not_after = cert_detail.get("NotAfter")
    if not not_after:
        return "SKIPPED", f"Certificate for '{domain}' is ISSUED but has no NotAfter date available"

    days_remaining = (not_after - datetime.now(timezone.utc)).days

    if days_remaining > threshold_days:
        return "COMPLIANT", f"Certificate for '{domain}' expires in {days_remaining} day(s) (on {not_after.strftime('%Y-%m-%d')}) - above the {threshold_days}-day threshold"

    return "NON_COMPLIANT", f"Certificate for '{domain}' expires in {days_remaining} day(s) (on {not_after.strftime('%Y-%m-%d')}) - at or below the {threshold_days}-day threshold"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions, threshold_days):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}")
    print(f"Expiry threshold: {threshold_days} day(s)\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("acm", region_name=region)
            cert_arns = []
            for page in client.get_paginator("list_certificates").paginate():
                cert_arns.extend(c["CertificateArn"] for c in page.get("CertificateSummaryList", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "ACM endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "CertificateArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "CertificateArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for cert_arn in tqdm(cert_arns, desc=f"  {region}", leave=False):
            total_checked += 1

            try:
                cert_detail = client.describe_certificate(CertificateArn=cert_arn)["Certificate"]
                status, evidence = evaluate_certificate(cert_detail, threshold_days)
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1
            except ClientError as e:
                _, reason = classify_error(e)
                status = "SKIPPED"
                evidence = f"Could not fetch certificate details: {reason}"
                skipped += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate certificate: {e}"
                skipped += 1

            results.append({
                "Region": region, "CertificateArn": cert_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"acm_certificate_expiry_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "CertificateArn", "Status", "Evidence"])
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    parser.add_argument("--threshold-days", type=int, default=DEFAULT_THRESHOLD_DAYS, help=f"Minimum days until expiry to be COMPLIANT (default: {DEFAULT_THRESHOLD_DAYS})")
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
        regions = get_regions(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions, args.threshold_days
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()