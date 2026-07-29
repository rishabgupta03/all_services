#!/usr/bin/env python3
"""
Control: S3 bucket is not publicly accessible to everyone or authenticated
AWS users.

This is broader than a "public write" check: it looks at ALL avenues that
can make a bucket publicly accessible, not just its bucket policy:

  1. S3 Block Public Access (bucket-level) - if all four settings are
     enabled, S3 enforces non-public access regardless of underlying ACL
     or policy grants, so the bucket is treated as COMPLIANT outright.
  2. Bucket ACL - flags any grant to the "AllUsers" or
     "AuthenticatedUsers" predefined groups (any permission: READ, WRITE,
     READ_ACP, WRITE_ACP, FULL_CONTROL).
  3. Bucket policy - flags any Allow statement with a wildcard principal
     ("*" or {"AWS": "*"}) and no restricting Condition, for ANY action
     (not just write actions - this control is about accessibility in
     general, not specifically write access).

A bucket is NON_COMPLIANT if Block Public Access is not fully enabled AND
either the ACL or the policy grants access to AllUsers/AuthenticatedUsers.

Requires: pip install boto3 tqdm --break-system-packages

Usage:
    python s3_bucket_not_publicly_accessible.py -R arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>

Required IAM permissions (in addition to sts:AssumeRole on the target role):
    s3:ListAllMyBuckets
    s3:GetBucketLocation
    s3:GetBucketPolicy
    s3:GetBucketAcl
    s3:GetBucketPublicAccessBlock
The AWS managed policy AmazonS3ReadOnlyAccess covers all of these.
"""

import argparse
import csv
import json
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
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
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


def public_access_block_fully_enabled(pab_config):
    """True only if all four Block Public Access settings are True."""
    if not pab_config:
        return False
    keys = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
    return all(pab_config.get(k) is True for k in keys)


def find_public_acl_grants(acl_resp):
    """Returns a list of finding strings for ACL grants to public groups."""
    findings = []
    for grant in acl_resp.get("Grants", []):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") == "Group":
            uri = grantee.get("URI", "")
            if uri in PUBLIC_GROUP_URIS:
                permission = grant.get("Permission", "UNKNOWN")
                findings.append(f"ACL grants {permission} to {PUBLIC_GROUP_URIS[uri]}")
    return findings


def statement_is_public(statement):
    """
    Returns True if a policy statement grants (any) access to a wildcard
    principal without a restricting Condition.
    """
    if statement.get("Effect") != "Allow":
        return False

    principal = statement.get("Principal")
    is_wildcard_principal = (
        principal == "*"
        or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
    )
    if not is_wildcard_principal:
        return False

    if statement.get("Condition"):
        return False

    return True


def find_public_policy_statements(policy_doc):
    """Returns a list of finding strings for policy statements granting public access."""
    findings = []
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if statement_is_public(stmt):
            sid = stmt.get("Sid", "NoSid")
            actions = stmt.get("Action", "N/A")
            if isinstance(actions, list):
                actions = ",".join(actions)
            findings.append(f"Policy Sid={sid} Action={actions} grants access to Principal=*")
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

        s3_regional = session.client("s3", region_name=region)

        # --- Block Public Access ---
        try:
            pab_resp = s3_regional.get_public_access_block(Bucket=bucket_name)
            pab_config = pab_resp.get("PublicAccessBlockConfiguration", {})
        except ClientError as e:
            code, _ = error_evidence(e)
            # No PAB config set at all is a normal/common state, not an error worth skipping over.
            pab_config = {} if code == "NoSuchPublicAccessBlockConfiguration" else None
            if pab_config is None:
                _, evidence = error_evidence(e)
                skipped += 1
                results.append({
                    "BucketName": bucket_name,
                    "Region": region,
                    "Status": "SKIPPED",
                    "Evidence": f"get_public_access_block failed: {evidence}"
                })
                continue
        except BotoCoreError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "BucketName": bucket_name,
                "Region": region,
                "Status": "SKIPPED",
                "Evidence": f"get_public_access_block failed: {evidence}"
            })
            continue

        if public_access_block_fully_enabled(pab_config):
            total_checked += 1
            compliant += 1
            results.append({
                "BucketName": bucket_name,
                "Region": region,
                "Status": "COMPLIANT",
                "Evidence": "Block Public Access is fully enabled (all 4 settings True); "
                            "public access is enforced regardless of ACL/policy"
            })
            continue

        # --- Bucket ACL ---
        try:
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

        acl_findings = find_public_acl_grants(acl_resp)

        # --- Bucket Policy ---
        try:
            policy_resp = s3_regional.get_bucket_policy(Bucket=bucket_name)
            policy_doc = json.loads(policy_resp["Policy"])
            policy_findings = find_public_policy_statements(policy_doc)
        except ClientError as e:
            code, _ = error_evidence(e)
            if code == "NoSuchBucketPolicy":
                policy_findings = []
            else:
                _, evidence = error_evidence(e)
                skipped += 1
                results.append({
                    "BucketName": bucket_name,
                    "Region": region,
                    "Status": "SKIPPED",
                    "Evidence": f"get_bucket_policy failed: {evidence}"
                })
                continue
        except (BotoCoreError, json.JSONDecodeError) as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "BucketName": bucket_name,
                "Region": region,
                "Status": "SKIPPED",
                "Evidence": f"get_bucket_policy failed: {evidence}"
            })
            continue

        total_checked += 1
        all_findings = acl_findings + policy_findings

        if not all_findings:
            status = "COMPLIANT"
            compliant += 1
            evidence = "No public ACL grants and no public bucket policy statements found"
        else:
            status = "NON_COMPLIANT"
            non_compliant += 1
            evidence = "; ".join(all_findings)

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
    filename = f"s3_bucket_not_publicly_accessible_{account_id}_{timestamp}.csv"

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
        description="Check S3 buckets are not publicly accessible to everyone or authenticated AWS users."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "S3 - Bucket Is Not Publicly Accessible"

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