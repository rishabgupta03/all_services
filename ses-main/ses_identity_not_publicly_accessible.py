#!/usr/bin/env python3
"""
Control: SES Identity Resource Policy - No Public Access
Checks every SES identity (domain/email) in every enabled region for
identity-level resource policies that allow public ("*") access without
restricting conditions.
"""

import boto3
import argparse
import csv
import json
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SES Identity Resource Policy - No Public Access"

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
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "Throttling": "Request throttled by AWS",
        "OptInRequired": "Region not opted in / service unavailable",
        "EndpointConnectionError": "Region endpoint unreachable",
    }
    return mapping.get(code, f"Error: {code}")


def policy_allows_public_access(policy_doc):
    """
    Returns (is_public, reason).
    Public = any Allow statement with Principal "*" (or AWS: "*")
    and no restricting Condition block.
    """
    try:
        statements = policy_doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue

            principal = stmt.get("Principal")
            is_wildcard_principal = (
                principal == "*"
                or (isinstance(principal, dict) and principal.get("AWS") == "*")
            )

            if is_wildcard_principal and "Condition" not in stmt:
                return True, "Statement allows '*' principal with no restricting Condition"

        return False, "No public ('*') principal without Condition found"
    except Exception:
        return False, "Unable to parse policy statements - treated as non-public"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("sesv2", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "Identity": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List identities (paginated)
        try:
            identities = []
            paginator = client.get_paginator("list_email_identities")
            for page in paginator.paginate():
                identities.extend(page.get("EmailIdentities", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "Identity": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list identities - {classify_error(e)}",
            })
            continue

        if not identities:
            continue

        for identity in identities:
            identity_name = identity.get("IdentityName")
            resource_arn = f"arn:aws:ses:{region}:{account_id}:identity/{identity_name}"

            try:
                policy_resp = client.get_email_identity_policies(EmailIdentity=identity_name)
                policies = policy_resp.get("Policies", {})
            except ClientError as e:
                total_checked += 1
                skipped += 1
                results.append({
                    "Region": region, "Identity": identity_name, "ResourceArn": resource_arn,
                    "Status": "SKIPPED", "Evidence": classify_error(e),
                })
                continue

            total_checked += 1

            if not policies:
                # No resource policy attached -> no public access possible
                compliant += 1
                results.append({
                    "Region": region, "Identity": identity_name, "ResourceArn": resource_arn,
                    "Status": "COMPLIANT", "Evidence": "No identity resource policy attached",
                })
                continue

            is_public = False
            reasons = []
            for policy_name, policy_json in policies.items():
                try:
                    doc = json.loads(policy_json)
                except (TypeError, ValueError):
                    reasons.append(f"{policy_name}: could not parse policy JSON")
                    continue
                public, reason = policy_allows_public_access(doc)
                reasons.append(f"{policy_name}: {reason}")
                if public:
                    is_public = True

            if is_public:
                non_compliant += 1
                status = "NON_COMPLIANT"
            else:
                compliant += 1
                status = "COMPLIANT"

            results.append({
                "Region": region, "Identity": identity_name, "ResourceArn": resource_arn,
                "Status": status, "Evidence": " | ".join(reasons),
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"ses_identity_public_access_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "Identity", "ResourceArn", "Status", "Evidence"]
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
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
