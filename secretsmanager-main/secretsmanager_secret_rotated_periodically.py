#!/usr/bin/env python3
"""
Control: Secrets Manager secret is rotated within the configured maximum
number of days.

Unlike the "rotation enabled" control, this checks actual rotation
recency. LastRotatedDate (already present in list_secrets summaries) is
used as the reference point; if the secret has never been rotated,
CreatedDate is used instead, since a brand-new secret that has not yet hit
its first rotation cycle should not be judged the same as one that is
actually overdue. --max-days is CLI-configurable rather than hardcoded.
"""

import argparse
import csv
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Secrets Manager Secret Rotated Within Configured Maximum Days"
DEFAULT_MAX_DAYS = 90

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
        "ResourceNotFoundException": "Secret not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def evaluate_secret_rotation_recency(secret, max_days):
    """Return (status, evidence) for one secret's rotation recency."""
    last_rotated = secret.get("LastRotatedDate")
    created = secret.get("CreatedDate")
    reference = last_rotated or created
    basis = "last rotation" if last_rotated else "creation (never rotated)"

    if not reference:
        return "SKIPPED", "No LastRotatedDate or CreatedDate available to evaluate recency"

    days_since = (datetime.now(timezone.utc) - reference).days
    rotation_note = "automatic rotation is enabled" if secret.get("RotationEnabled") else "automatic rotation is NOT enabled"

    if days_since <= max_days:
        return "COMPLIANT", f"{days_since} day(s) since {basis} - within the {max_days}-day threshold ({rotation_note})"

    return "NON_COMPLIANT", f"{days_since} day(s) since {basis} - exceeds the {max_days}-day threshold ({rotation_note})"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions, max_days):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}")
    print(f"Maximum days since rotation: {max_days}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("secretsmanager", region_name=region)
            secrets = []
            for page in client.get_paginator("list_secrets").paginate():
                secrets.extend(page.get("SecretList", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "Secrets Manager endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "SecretName": "N/A", "SecretArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "SecretName": "N/A", "SecretArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for secret in tqdm(secrets, desc=f"  {region}", leave=False):
            if secret.get("DeletedDate"):
                continue  # not counted - pending deletion, not an active resource

            total_checked += 1
            secret_name = secret.get("Name", "N/A")
            secret_arn = secret.get("ARN", "N/A")

            try:
                status, evidence = evaluate_secret_rotation_recency(secret, max_days)
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate secret: {e}"
                skipped += 1

            results.append({
                "Region": region, "SecretName": secret_name, "SecretArn": secret_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"secretsmanager_rotation_recency_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "SecretName", "SecretArn", "Status", "Evidence"]
        )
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
    parser.add_argument("--max-days", type=int, default=DEFAULT_MAX_DAYS, help=f"Maximum days since last rotation to be COMPLIANT (default: {DEFAULT_MAX_DAYS})")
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
        session, account_id, regions, args.max_days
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