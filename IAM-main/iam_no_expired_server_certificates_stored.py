#!/usr/bin/env python3
"""
Control:  iam_no_expired_server_certificates_stored
Title:    IAM server certificate is not expired
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_no_expired_server_certificates_stored"
CONTROL_TITLE = "IAM server certificate is not expired"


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
# IAM is a global service - server certificates stored in IAM are not
# region-scoped, so this scans once against the global IAM endpoint
# instead of looping over get_regions(). A single "global" pseudo-
# region keeps the CSV shape identical to the regional scripts.

GLOBAL_REGION = "global"


# ==================================================
# HELPERS
# ==================================================

def classify_error(error):
    """Turn a ClientError into a short, human-readable evidence string."""
    code = error.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
        return f"Access denied ({code})"
    return f"API error ({code})"


def list_server_certificates(iam):
    certs = []
    paginator = iam.get_paginator("list_server_certificates")
    for page in paginator.paginate():
        certs.extend(page.get("ServerCertificateMetadataList", []))
    return certs


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam", region_name="us-east-1")  # IAM API endpoint is global

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    try:
        certs = list_server_certificates(iam)
    except ClientError as e:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, 0, 0, 0, 1

    if not certs:
        # Nothing stored means nothing can be expired.
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "COMPLIANT",
            "Evidence": "No IAM server certificates are stored",
        })
        return results, 1, 1, 0, 0

    now = datetime.now(timezone.utc)

    for cert in tqdm(certs, desc="Checking IAM server certificates"):
        cert_name = cert["ServerCertificateName"]
        cert_arn = cert.get("Arn", "N/A")
        total_checked += 1

        try:
            expiration = cert.get("Expiration")
            if expiration is None:
                status = "SKIPPED"
                evidence = "No expiration date returned for this certificate"
                skipped += 1
            elif expiration < now:
                status = "NON_COMPLIANT"
                evidence = f"Certificate expired on {expiration.isoformat()}"
                non_compliant += 1
            else:
                status = "COMPLIANT"
                evidence = f"Certificate is valid until {expiration.isoformat()}"
                compliant += 1

        except ClientError as e:
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": cert_name,
            "ResourceArn": cert_arn,
            "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_ID}")
    print(f"TITLE:   {CONTROL_TITLE}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    filename = write_csv(results, account_id)

    print("\n" + "-" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Report    : {filename}")
    print("-" * 60)


if __name__ == "__main__":
    main()
