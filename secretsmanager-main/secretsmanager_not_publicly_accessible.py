#!/usr/bin/env python3
"""
Control: Secrets Manager secret resource policy does not allow public
access.

get_resource_policy returns the policy as a JSON string, or throws
ResourceNotFoundException if no policy is attached at all - absence of a
policy means access is governed purely by IAM, so that is COMPLIANT.

Each Allow statement's Principal is checked for a wildcard ("*" directly,
or {"AWS": "*"} / a list containing "*"). A wildcard principal is flagged
NON_COMPLIANT regardless of whether a Condition is present - a Condition
(e.g. restricting to a specific VPC endpoint or AWS Org) could make such a
statement legitimately non-public in practice, but correctly evaluating
arbitrary condition logic is complex; this errs toward flagging for manual
review rather than risking a false COMPLIANT on a genuinely public policy.
The evidence notes explicitly when a Condition is present.
"""

import argparse
import csv
import json
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Secrets Manager Secret Resource Policy Does Not Allow Public Access"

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


def has_wildcard_principal(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        if aws_principal == "*":
            return True
        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True
    return False


def find_public_statements(policy_doc):
    """Return a list of finding strings for any Allow statement granting
    access to a wildcard principal."""
    findings = []
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for i, stmt in enumerate(statements):
        if stmt.get("Effect") != "Allow":
            continue
        if has_wildcard_principal(stmt.get("Principal")):
            condition_note = "with a Condition present (review manually)" if stmt.get("Condition") else "with NO Condition restricting access"
            findings.append(f"Statement[{i}] grants access to principal '*' {condition_note}")

    return findings


def evaluate_secret_policy(client, secret_arn):
    """Return (status, evidence) for one secret's resource policy."""
    try:
        resp = client.get_resource_policy(SecretId=secret_arn)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "ResourceNotFoundException":
            return "COMPLIANT", "No resource policy is attached to this secret"
        raise

    raw_policy = resp.get("ResourcePolicy")
    if not raw_policy:
        return "COMPLIANT", "No resource policy is attached to this secret"

    policy_doc = json.loads(raw_policy)
    findings = find_public_statements(policy_doc)

    if findings:
        return "NON_COMPLIANT", "; ".join(findings)

    return "COMPLIANT", "Resource policy is attached but grants no wildcard principal access"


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
                status, evidence = evaluate_secret_policy(client, secret_arn)
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            except ClientError as e:
                _, reason = classify_error(e)
                status = "SKIPPED"
                evidence = f"Could not fetch resource policy: {reason}"
                skipped += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate secret policy: {e}"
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
    filename = f"secretsmanager_no_public_policy_{account_id}_{timestamp}.csv"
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