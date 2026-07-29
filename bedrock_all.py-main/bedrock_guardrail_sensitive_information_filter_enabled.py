#!/usr/bin/env python3
"""
Control      : Amazon Bedrock Guardrail blocks or masks sensitive information
Compliance   : A guardrail is COMPLIANT when sensitiveInformationPolicy contains
               AT LEAST ONE entry (either a PII entity OR a regex pattern) with
               action BLOCK or ANONYMIZE.
               A guardrail with only NONE actions, or no sensitiveInformationPolicy
               at all, is NON_COMPLIANT.
               Guardrails in FAILED / DELETING / transient status are SKIPPED.

Related      : "Amazon Bedrock Guardrail blocks or masks sensitive DATA" (separate
               control) requires BOTH PII entities AND regex patterns configured
               together. This control requires only ONE of either.

Scope        : All guardrails in every enabled region (DRAFT version evaluated).
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = "Amazon Bedrock Guardrail - Blocks or Masks Sensitive Information"

# Actions that satisfy the control (NONE does NOT satisfy it)
COMPLIANT_ACTIONS = {"BLOCK", "ANONYMIZE"}

# Guardrail statuses that cannot be evaluated
NON_EVALUABLE_STATUSES = {"FAILED", "DELETING", "CREATING", "UPDATING", "VERSIONING"}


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
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    if isinstance(e, EndpointConnectionError):
        return f"RegionUnavailable: {str(e)}"
    return f"Error: {str(e)}"


def has_compliant_entries(entries):
    """Return True if at least one entry has a compliant (BLOCK or ANONYMIZE) action."""
    return any(e.get("action", "NONE") in COMPLIANT_ACTIONS for e in entries)


def count_compliant(entries):
    """Return count of entries with BLOCK or ANONYMIZE action."""
    return sum(1 for e in entries if e.get("action", "NONE") in COMPLIANT_ACTIONS)


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_guardrail(detail, region, account_id):
    """
    Evaluate a single guardrail's full detail (from get_guardrail).
    COMPLIANT if AT LEAST ONE PII entity OR regex pattern has action BLOCK or ANONYMIZE.
    """
    name = detail.get("name", "N/A")
    guardrail_id = detail.get("guardrailId", "N/A")
    arn = detail.get("guardrailArn",
                     f"arn:aws:bedrock:{region}:{account_id}:guardrail/{guardrail_id}")
    status = detail.get("status", "UNKNOWN")
    resource_id = f"{name} ({guardrail_id})"

    # Skip guardrails in transient or terminal-error states
    if status in NON_EVALUABLE_STATUSES:
        return {
            "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "SKIPPED",
            "Evidence": f"Guardrail status is '{status}' - cannot evaluate compliance"
        }

    sensitive_policy = detail.get("sensitiveInformationPolicy") or {}
    pii_entities = sensitive_policy.get("piiEntities") or []
    regexes = sensitive_policy.get("regexes") or []

    pii_compliant_count = count_compliant(pii_entities)
    regex_compliant_count = count_compliant(regexes)

    has_pii_compliant = pii_compliant_count > 0
    has_regex_compliant = regex_compliant_count > 0

    # OR logic: either PII OR regex with a compliant action is sufficient
    if has_pii_compliant or has_regex_compliant:
        parts = []
        if has_pii_compliant:
            parts.append(
                f"{pii_compliant_count} of {len(pii_entities)} PII "
                f"entity/entities with BLOCK/ANONYMIZE"
            )
        if has_regex_compliant:
            parts.append(
                f"{regex_compliant_count} of {len(regexes)} regex "
                f"pattern(s) with BLOCK/ANONYMIZE"
            )
        return {
            "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "COMPLIANT",
            "Evidence": "Sensitive information policy satisfies control - " + "; ".join(parts)
        }

    # Build specific non-compliant reason
    reasons = []
    if pii_entities:
        reasons.append(
            f"{len(pii_entities)} PII entity/entities configured but all have action=NONE"
        )
    else:
        reasons.append("no PII entities configured")

    if regexes:
        reasons.append(
            f"{len(regexes)} regex pattern(s) configured but all have action=NONE"
        )
    else:
        reasons.append("no regex patterns configured")

    return {
        "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
        "ResourceArn": arn, "Status": "NON_COMPLIANT",
        "Evidence": (
            "No BLOCK/ANONYMIZE sensitive information handling found - "
            + "; ".join(reasons)
        )
    }


# ==================================================
# DRIVER
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("bedrock", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "N/A", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        try:
            paginator = client.get_paginator("list_guardrails")
            summaries = [
                g
                for page in paginator.paginate()
                for g in page.get("guardrails", [])
            ]
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "Guardrail", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        for summary in tqdm(summaries, desc=f"  {region}", leave=False):
            guardrail_id = summary.get("guardrailId", "N/A")
            try:
                resp = client.get_guardrail(
                    guardrailIdentifier=guardrail_id,
                    guardrailVersion="DRAFT"
                )
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceType": "Guardrail",
                    "ResourceId": guardrail_id, "ResourceArn": "N/A",
                    "Status": "SKIPPED", "Evidence": classify_error(e)
                })
                continue

            row = evaluate_guardrail(resp, region, account_id)
            total_checked += 1
            if row["Status"] == "COMPLIANT":
                compliant += 1
            elif row["Status"] == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1
            results.append(row)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"bedrock_guardrail_sensitive_info_{account_id}_{timestamp}.csv"
    fieldnames = [
        "Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()