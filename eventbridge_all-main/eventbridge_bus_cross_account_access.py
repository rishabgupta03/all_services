#!/usr/bin/env python3
"""
Control: AWS EventBridge event bus does not allow cross-account access.

Checks every EventBridge event bus in every enabled region and inspects its
resource-based policy. A bus is non-compliant if its policy grants access
(Effect: Allow) to any AWS account other than the current account, or to
everyone ("*") without a restricting condition.
"""

import boto3
import argparse
import csv
import json
import re
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


ARN_ACCOUNT_RE = re.compile(r"arn:aws:iam::(\d{12}):")


def extract_principal_accounts(principal):
    """
    Given a policy 'Principal' value, return a set of account IDs it
    references, plus a bool indicating if it includes a bare wildcard "*".
    """
    accounts = set()
    has_wildcard = False

    def handle_value(value):
        nonlocal has_wildcard
        if value == "*":
            has_wildcard = True
            return
        match = ARN_ACCOUNT_RE.search(value)
        if match:
            accounts.add(match.group(1))
        elif value.isdigit() and len(value) == 12:
            accounts.add(value)

    if isinstance(principal, str):
        handle_value(principal)
    elif isinstance(principal, dict):
        for v in principal.values():
            if isinstance(v, list):
                for item in v:
                    handle_value(item)
            elif isinstance(v, str):
                handle_value(v)

    return accounts, has_wildcard


def analyze_policy(policy_json, own_account_id):
    """
    Returns a list of finding strings describing any cross-account or
    public access grants. Empty list means no such grants.
    """
    findings = []
    try:
        policy = json.loads(policy_json)
    except (json.JSONDecodeError, TypeError):
        return [f"Could not parse resource policy JSON"]

    for statement in policy.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue

        principal = statement.get("Principal")
        if principal is None:
            continue

        accounts, has_wildcard = extract_principal_accounts(principal)
        foreign_accounts = accounts - {own_account_id}
        has_condition = bool(statement.get("Condition"))

        if has_wildcard and not has_condition:
            findings.append("policy allows Principal '*' with no restricting Condition (public access)")
        elif has_wildcard and has_condition:
            findings.append("policy allows Principal '*' restricted only by a Condition block - review manually")

        if foreign_accounts:
            findings.append(
                f"policy grants access to external account(s): {', '.join(sorted(foreign_accounts))}"
            )

    return findings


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
            events = session.client("events", region_name=region)
            paginator = events.get_paginator("list_event_buses")
            buses = []
            for page in paginator.paginate():
                buses.extend(page.get("EventBuses", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "EventBusName": "N/A",
                "EventBusArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for bus in buses:
            total_checked += 1
            bus_name = bus.get("Name", "N/A")
            bus_arn = bus.get("Arn", "N/A")
            policy_json = bus.get("Policy")

            if not policy_json:
                status = "COMPLIANT"
                compliant += 1
                evidence = "No resource policy attached - cross-account access is not possible"
                results.append({
                    "Region": region,
                    "EventBusName": bus_name,
                    "EventBusArn": bus_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            findings = analyze_policy(policy_json, account_id)

            if not findings:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Resource policy present but grants no cross-account or public access"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "; ".join(findings)

            results.append({
                "Region": region,
                "EventBusName": bus_name,
                "EventBusArn": bus_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"eventbridge_no_cross_account_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "EventBusName", "EventBusArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "EventBusName": row["EventBusName"],
                "EventBusArn": row["EventBusArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check EventBridge event buses do not allow cross-account access."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "EventBridge - Event Bus Does Not Allow Cross-Account Access"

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