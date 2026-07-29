#!/usr/bin/env python3
"""
Control      : Amazon Bedrock Guardrail has Prompt Attack filter strength set to HIGH
Compliance   : A guardrail is COMPLIANT when contentPolicy.filters contains a
               PROMPT_ATTACK entry with inputStrength == HIGH.
               Note: PROMPT_ATTACK is an input-only filter (prompt injection comes
               from user input, not model output), so only inputStrength is checked.
               outputStrength is NONE by design and is not evaluated.
               A guardrail with no contentPolicy, no PROMPT_ATTACK filter, or
               PROMPT_ATTACK inputStrength of NONE / LOW / MEDIUM is NON_COMPLIANT.
               Guardrails in FAILED / DELETING / transient status are SKIPPED.
Scope        : All guardrails in every enabled region (DRAFT version evaluated).
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = "Amazon Bedrock Guardrail - Prompt Attack Filter Strength Set to HIGH"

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


def find_prompt_attack_filter(filters):
    """Return the PROMPT_ATTACK filter entry from the contentPolicy filters list, or None."""
    for f in filters or []:
        if f.get("type") == "PROMPT_ATTACK":
            return f
    return None


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_guardrail(detail, region, account_id):
    name = detail.get("name", "N/A")
    guardrail_id = detail.get("guardrailId", "N/A")
    arn = detail.get("guardrailArn",
                     f"arn:aws:bedrock:{region}:{account_id}:guardrail/{guardrail_id}")
    status = detail.get("status", "UNKNOWN")
    resource_id = f"{name} ({guardrail_id})"

    if status in NON_EVALUABLE_STATUSES:
        return {
            "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "SKIPPED",
            "Evidence": f"Guardrail status is '{status}' - cannot evaluate compliance"
        }

    content_policy = detail.get("contentPolicy") or {}
    filters = content_policy.get("filters") or []
    prompt_attack = find_prompt_attack_filter(filters)

    if not prompt_attack:
        return {
            "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "NON_COMPLIANT",
            "Evidence": (
                "No PROMPT_ATTACK filter configured in contentPolicy - "
                "guardrail provides no protection against prompt injection attacks"
            )
        }

    input_strength = prompt_attack.get("inputStrength", "NONE")
    input_enabled = prompt_attack.get("inputEnabled", True)

    if input_strength == "HIGH" and input_enabled:
        return {
            "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "COMPLIANT",
            "Evidence": (
                f"PROMPT_ATTACK filter present with inputStrength=HIGH "
                f"and inputEnabled={input_enabled}"
            )
        }

    # NON_COMPLIANT - build a precise reason
    reasons = []
    if input_strength != "HIGH":
        reasons.append(
            f"inputStrength is '{input_strength}' (must be HIGH)"
        )
    if not input_enabled:
        reasons.append("inputEnabled is False (filter is disabled)")

    return {
        "Region": region, "ResourceType": "Guardrail", "ResourceId": resource_id,
        "ResourceArn": arn, "Status": "NON_COMPLIANT",
        "Evidence": "PROMPT_ATTACK filter present but insufficient - " + "; ".join(reasons)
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
    filename = f"bedrock_guardrail_prompt_attack_{account_id}_{timestamp}.csv"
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