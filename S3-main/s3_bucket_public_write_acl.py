#!/usr/bin/env python3
"""
Control: S3 bucket ACL does not grant write access to everyone or any
AWS customer.

Narrower than the bucket-policy write check: this control looks ONLY at
the bucket's ACL (not its bucket policy, and not Block Public Access -
those are separate controls). It flags a bucket if its ACL grants "WRITE"
or "FULL_CONTROL" permission (FULL_CONTROL implies write) to either of the
two predefined public groups:

  - "AllUsers"          -> anyone on the internet ("everyone")
  - "AuthenticatedUsers" -> any authenticated AWS account holder
                            ("any AWS customer")

READ / READ_ACP / WRITE_ACP grants to these groups are intentionally NOT
flagged here - they don't grant write access to object data and are
covered by other, separate controls (listability, ACP-read, etc.).

Requires: pip install boto3 tqdm --break-system-packages

Usage:
    python s3_bucket_acl_no_public_write.py -R arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>

Required IAM permissions (in addition to sts:AssumeRole on the target role):
    s3:ListAllMyBuckets
    s3:GetBucketLocation
    s3:GetBucketAcl
The AWS managed policy AmazonS3ReadOnlyAccess covers all of these.
"""

import argparse
import csv
import sys
from datetime import datetime, timezone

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


PUBLIC_GROUP_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers (everyone)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers (any AWS customer)",
}

# Only permissions that grant write access. FULL_CONTROL implies write.
WRITE_ACL_PERMISSIONS = {"WRITE", "FULL_CONTROL"}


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


def normalize_region(location_constraint):
    """get_bucket_location quirks: None -> us-east-1, 'EU' -> eu-west-1."""
    if location_constraint is None:
        return "us-east-1"
    if location_constraint == "EU":
        return "eu-west-1"
    return location_constraint


def find_public_write_acl_grants(acl_resp):
    """Returns findings for ACL grants that give a public group WRITE access."""
    findings = []
    for grant in acl_resp.get("Grants", []):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") != "Group":
            continue
        uri = grantee.get("URI", "")
        if uri not in PUBLIC_GROUP_URIS:
            continue
        permission = grant.get("Permission", "UNKNOWN")
        if permission in WRITE_ACL_PERMISSIONS:
            findings.append(f"ACL grants {permission} to {PUBLIC_GROUP_URIS[uri]}")
    return findings


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    s3_global = session.client("s3", region_name="us-east-1")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    try:
        buckets = s3_global.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        code, evidence = error_evidence(e)
        print(f"\nFATAL: Could not list buckets in account: {evidence}\n")
        sys.exit(1)

    print(f"\nBuckets to Scan: {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Scanning Buckets"):
        bucket_name = bucket["Name"]

        try:
            location_resp = s3_global.get_bucket_location(Bucket=bucket_name)
            region = normalize_region(location_resp.get("LocationConstraint"))
        except (ClientError, BotoCoreError) as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "BucketName": bucket_name,
                "Region": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"get_bucket_location failed: {evidence}"
            })
            continue

        try:
            s3_regional = session.client("s3", region_name=region)
            acl_resp = s3_regional.get_bucket_acl(Bucket=bucket_name)
        except (ClientError, BotoCoreError) as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "BucketName": bucket_name,
                "Region": region,
                "Status": "SKIPPED",
                "Evidence": f"get_bucket_acl failed: {evidence}"
            })
            continue

        total_checked += 1
        findings = find_public_write_acl_grants(acl_resp)

        if not findings:
            status = "COMPLIANT"
            compliant += 1
            evidence = "Bucket ACL does not grant WRITE or FULL_CONTROL to AllUsers or AuthenticatedUsers"
        else:
            status = "NON_COMPLIANT"
            non_compliant += 1
            evidence = "; ".join(findings)

        results.append({
            "BucketName": bucket_name,
            "Region": region,
            "Status": status,
            "Evidence": evidence
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    filename = f"s3_bucket_acl_no_public_write_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "BucketName", "Region", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "BucketName": row["BucketName"],
                "Region": row["Region"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check S3 bucket ACLs do not grant write access to everyone or any AWS customer."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "S3 - Bucket ACL Does Not Grant Public Write Access"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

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