#!/usr/bin/env python3
"""
Control: ACM certificate is imported or has certificate transparency
logging enabled.

Certificate Type determines how this is evaluated:
  - IMPORTED: COMPLIANT immediately - CT logging is an AWS-issuance
    concern, and an imported certificate's provenance is outside ACM's
    control by definition, so the control's "or" is satisfied.
  - PRIVATE (ACM Private CA): SKIPPED, not evaluated either way - private
    CA certificates are never publicly trusted or CT-logged by design.
  - AMAZON_ISSUED: checked against
    Options.CertificateTransparencyLoggingPreference (ENABLED/DISABLED).
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "ACM Certificate Is Imported Or Has Certificate Transparency Logging Enabled"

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


def evaluate_certificate(cert_detail):
    """Return (status, evidence) for one ACM certificate's CT logging/import status."""
    domain = cert_detail.get("DomainName", "N/A")
    cert_type = cert_detail.get("Type", "UNKNOWN")

    if cert_type == "IMPORTED":
        return "COMPLIANT", f"Certificate for '{domain}' is IMPORTED - CT logging requirement satisfied by import"

    if cert_type == "PRIVATE":
        return "SKIPPED", f"Certificate for '{domain}' is a PRIVATE CA certificate - CT logging not applicable"

    if cert_type == "AMAZON_ISSUED":
        ct_pref = cert_detail.get("Options", {}).get("CertificateTransparencyLoggingPreference", "ENABLED")
        if ct_pref == "ENABLED":
            return "COMPLIANT", f"Certificate for '{domain}' is AMAZON_ISSUED with Certificate Transparency logging ENABLED"
        return "NON_COMPLIANT", f"Certificate for '{domain}' is AMAZON_ISSUED but Certificate Transparency logging is {ct_pref}"

    return "SKIPPED", f"Certificate for '{domain}' has an unrecognized Type: {cert_type}"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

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
                status, evidence = evaluate_certificate(cert_detail)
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
    filename = f"acm_imported_or_ct_logging_{account_id}_{timestamp}.csv"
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
        session, account_id, regions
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