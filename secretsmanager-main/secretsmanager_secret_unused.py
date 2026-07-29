#!/usr/bin/env python3
"""
Control: Secrets Manager secret has been accessed within the last 90 days.

Checks every Secrets Manager secret in every enabled region and verifies
its LastAccessedDate (as reported directly by Secrets Manager itself, no
CloudTrail needed) falls within the last 90 days. Secrets that have never
been accessed at all (no LastAccessedDate present) are NON_COMPLIANT with
distinct evidence text from secrets that were accessed but have since gone
stale, so you can tell "never used" apart from "used once, then abandoned."

Note: LastAccessedDate reflects GetSecretValue / GetSecretString calls; it
does not update for read-only metadata calls like DescribeSecret.

Requires: pip install boto3 tqdm --break-system-packages

Usage:
    python secretsmanager_secret_accessed_90_days.py -R arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>
    python secretsmanager_secret_accessed_90_days.py -R arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME> --days 90
    python secretsmanager_secret_accessed_90_days.py
        (uses default credentials/session instead of assuming a role)

Required IAM permissions (in addition to sts:AssumeRole on the target role,
if a role is being assumed):
    secretsmanager:ListSecrets
The AWS managed policy SecretsManagerReadWrite (or a custom
secretsmanager:ListSecrets-only policy) covers this.
"""

import argparse
import csv
import sys
from datetime import datetime, timezone, timedelta

try:
    import boto3
    from botocore.exceptions import ClientError, BotoCoreError
except ImportError:
    print(
        "\nERROR: The 'boto3' package is not installed in this Python environment.\n"
        "Fix with:\n"
        "    pip install boto3 --break-system-packages\n"
    )
    sys.exit(1)

try:
    from tqdm import tqdm
except ImportError:
    print(
        "\nERROR: The 'tqdm' package is not installed in this Python environment.\n"
        "Fix with:\n"
        "    pip install tqdm --break-system-packages\n"
    )
    sys.exit(1)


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
            aws_session_token=creds["SessionToken"]
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session, requested_regions=None):
    ec2 = session.client("ec2", region_name="us-east-1")
    all_regions = [r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]]
    if requested_regions:
        return [r for r in all_regions if r in requested_regions]
    return all_regions


# ==================================================
# HELPERS
# ==================================================
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "UnknownError")
        message = e.response.get("Error", {}).get("Message", str(e))
    else:
        code = e.__class__.__name__
        message = str(e)
    return code, f"{code}: {message}"[:200]


def list_secrets(sm_client):
    """Returns all secrets in a region, including their metadata fields."""
    paginator = sm_client.get_paginator("list_secrets")
    secrets = []
    for page in paginator.paginate(IncludePlannedDeletion=False):
        secrets.extend(page.get("SecretList", []))
    return secrets


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions, max_age_days):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=max_age_days)

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        sm_client = session.client("secretsmanager", region_name=region)

        try:
            secrets = list_secrets(sm_client)
        except (ClientError, BotoCoreError) as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "SecretName": "N/A",
                "SecretArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for secret in secrets:
            name = secret.get("Name", "N/A")
            arn = secret.get("ARN", "N/A")

            # Skip secrets currently scheduled for deletion - they're being
            # removed, not a live "is this secret stale" question.
            if secret.get("DeletedDate"):
                continue

            total_checked += 1
            last_accessed = secret.get("LastAccessedDate")  # datetime or absent

            if last_accessed is None:
                status = "NON_COMPLIANT"
                non_compliant += 1
                created = secret.get("CreatedDate")
                created_str = created.strftime("%Y-%m-%d") if created else "unknown date"
                evidence = f"Never accessed (LastAccessedDate not set; created {created_str})"
            elif last_accessed >= cutoff:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Last accessed {last_accessed.strftime('%Y-%m-%d')} (within {max_age_days} days)"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                days_stale = (now - last_accessed).days
                evidence = f"Last accessed {last_accessed.strftime('%Y-%m-%d')} ({days_stale} days ago, exceeds {max_age_days}-day threshold)"

            results.append({
                "Region": region,
                "SecretName": name,
                "SecretArn": arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    filename = f"secretsmanager_secret_accessed_90_days_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "SecretName", "SecretArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "SecretName": row["SecretName"],
                "SecretArn": row["SecretArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Secrets Manager secrets have been accessed within the last N days."
    )
    parser.add_argument(
        "-R", "--role-arn",
        required=False,
        default=None,
        help="IAM Role ARN to assume (optional; if omitted, uses default credentials/session)"
    )
    parser.add_argument("--regions", nargs="*", default=None, help="Optional list of regions to scan (default: all enabled regions)")
    parser.add_argument("--days", type=int, default=90, help="Staleness threshold in days (default: 90)")
    args = parser.parse_args()

    session = get_session(args.role_arn)

    # Derive the account ID from the role ARN if one was given (cheaper, no
    # extra API call); otherwise ask STS who we are under the default session.
    if args.role_arn:
        account_id = args.role_arn.split(":")[4]
    else:
        account_id = get_account_id(session)

    regions = get_regions(session, args.regions)

    control_name = f"Secrets Manager - Secret Accessed Within Last {args.days} Days"

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions, args.days)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()
