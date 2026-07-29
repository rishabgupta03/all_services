#!/usr/bin/env python3
"""
Control: S3 bucket policy does not allow public write access.

Checks every S3 bucket's bucket policy in the account and verifies no
statement grants "write" actions (PutObject, DeleteObject, PutObjectAcl,
etc.) to a public principal ("*" or {"AWS": "*"}) without a Condition that
restricts it. Buckets with no bucket policy at all are COMPLIANT for this
control (no policy means no policy-granted public write access - it says
nothing about ACLs, which are a separate control).

Requires: pip install boto3 tqdm --break-system-packages

Usage:
    python s3_bucket_no_public_write_access.py -R arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>

Required IAM permissions (in addition to sts:AssumeRole on the target role):
    s3:ListAllMyBuckets
    s3:GetBucketLocation
    s3:GetBucketPolicy
    s3:GetBucketPolicyStatus   (used only to annotate evidence, optional)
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


# Actions considered "write" access for this control. Includes the s3:*
# wildcard and service-level wildcards, since those implicitly grant write.
WRITE_ACTION_PREFIXES = (
    "s3:putobject",
    "s3:deleteobject",
    "s3:*",
    "*",
)
# Exact-match write actions not covered by the prefixes above.
WRITE_ACTIONS_EXACT = {
    "s3:putbucketpolicy",
    "s3:deletebucketpolicy",
    "s3:putbucketacl",
    "s3:putobjectacl",
    "s3:putobjectversionacl",
    "s3:restoreobject",
    "s3:abortmultipartupload",
    "s3:putbucketwebsite",
    "s3:putbucketpublicaccessblock",
    "s3:replicateobject",
    "s3:replicatedelete",
}


def is_write_action(action):
    a = action.lower()
    if a in WRITE_ACTIONS_EXACT:
        return True
    return any(a.startswith(prefix) for prefix in WRITE_ACTION_PREFIXES)


def statement_grants_public_write(statement):
    """
    Returns (is_public_write: bool, matched_actions: list[str]) for a
    single bucket policy statement.
    """
    if statement.get("Effect") != "Allow":
        return False, []

    principal = statement.get("Principal")
    is_wildcard_principal = (
        principal == "*"
        or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
    )
    if not is_wildcard_principal:
        return False, []

    # A Condition narrows the wildcard principal down (e.g. aws:SourceArn,
    # aws:PrincipalAccount, aws:SourceVpce) - treat as not truly public.
    if statement.get("Condition"):
        return False, []

    actions = statement.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]

    matched = [a for a in actions if is_write_action(a)]
    return (len(matched) > 0), matched


def find_public_write_statements(policy_doc):
    """Returns a list of finding strings for statements granting public write access."""
    findings = []
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        is_public_write, matched_actions = statement_grants_public_write(stmt)
        if is_public_write:
            sid = stmt.get("Sid", "NoSid")
            findings.append(f"Sid={sid} Actions={','.join(matched_actions)} Principal=*")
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
            policy_resp = s3_regional.get_bucket_policy(Bucket=bucket_name)
            policy_doc = json.loads(policy_resp["Policy"])
        except ClientError as e:
            code, _ = error_evidence(e)
            if code == "NoSuchBucketPolicy":
                # No policy at all -> nothing granted via policy -> compliant
                # for THIS control (ACL-based public write is a separate check).
                total_checked += 1
                compliant += 1
                results.append({
                    "BucketName": bucket_name,
                    "Region": region,
                    "Status": "COMPLIANT",
                    "Evidence": "No bucket policy attached (no policy-based public write access possible)"
                })
                continue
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
        findings = find_public_write_statements(policy_doc)

        if not findings:
            status = "COMPLIANT"
            compliant += 1
            evidence = "Bucket policy does not grant public write access"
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
    filename = f"s3_bucket_no_public_write_access_{account_id}_{timestamp}.csv"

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
        description="Check S3 bucket policies do not allow public write access."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "S3 - Bucket Policy Does Not Allow Public Write Access"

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