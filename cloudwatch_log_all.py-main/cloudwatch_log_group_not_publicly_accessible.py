#!/usr/bin/env python3
"""
Control      : CloudWatch Log Group Is Not Publicly Accessible
Description  : CloudWatch log groups have no resource policy of their own -
                public exposure happens via ACCOUNT-LEVEL CloudWatch Logs
                resource policies (logs:PutResourcePolicy), which can grant a
                wildcard principal access to log groups matching a resource
                pattern, often with no restricting condition. This script
                pulls every account-level resource policy per region, then
                checks each log group's ARN against any "Allow + Principal=*
                + no restrictive condition" statement that covers it.

Usage        : python3 cloudwatch_log_group_public_access_check.py [-R ROLE_ARN]

NOTE: describe_resource_policies is not guaranteed to have a boto3 paginator
(unlike describe_log_groups, which definitely does). To avoid repeating the
OperationNotPageableError mistake from an earlier script, resource policies
are paged manually with a plain nextToken loop instead of get_paginator().
"""

import argparse
import csv
import json
import sys
from datetime import datetime

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from tqdm import tqdm

# ==================================================
# CONFIG
# ==================================================
CONTROL_NAME = "CloudWatch Log Group Is Not Publicly Accessible"

# Condition keys that, if present, scope a wildcard principal down to a
# specific source - so the statement is no longer treated as "public".
RESTRICTIVE_CONDITION_KEYS = {
    "aws:SourceArn", "aws:SourceAccount", "aws:SourceOrgID", "aws:SourceOwner",
}

BOTO_RETRY_CONFIG = Config(retries={"max_attempts": 6, "mode": "adaptive"})

ERROR_CODE_MESSAGES = {
    "AccessDenied": "Access denied - caller lacks logs:Describe* permission",
    "AccessDeniedException": "Access denied - caller lacks logs:Describe* permission",
    "UnauthorizedOperation": "Caller is not authorized to perform this operation",
    "ThrottlingException": "Request throttled by CloudWatch Logs after retries",
    "OptInRequired": "Region requires opt-in and is not enabled for this account",
    "InvalidClientTokenId": "Invalid/expired credentials for this region",
    "ExpiredTokenException": "Session token expired during scan",
    "AuthFailure": "AWS was not able to validate the provided access credentials",
}


def describe_client_error(e: ClientError) -> str:
    """Return one short, human-readable line for a ClientError (no raw tracebacks)."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    message = e.response.get("Error", {}).get("Message", str(e))
    return f"{ERROR_CODE_MESSAGES.get(code, code)} ({message})"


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
    ec2 = session.client("ec2", region_name="us-east-1", config=BOTO_RETRY_CONFIG)
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def describe_all_resource_policies(logs_client):
    """Manually paged (nextToken) fetch of every account-level resource policy in the region."""
    policies = []
    kwargs = {}
    while True:
        resp = logs_client.describe_resource_policies(**kwargs)
        policies.extend(resp.get("resourcePolicies", []))
        next_token = resp.get("nextToken")
        if not next_token:
            break
        kwargs["nextToken"] = next_token
    return policies


def is_public_principal(principal):
    """True if Principal is '*' or {'AWS': '*'} or a list containing '*'."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        if aws_principal == "*":
            return True
        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True
    return False


def has_restrictive_condition(statement):
    """True if the statement's Condition block scopes access to a specific source."""
    for cond_map in statement.get("Condition", {}).values():
        if any(key in RESTRICTIVE_CONDITION_KEYS for key in cond_map):
            return True
    return False


def resource_matches_log_group(resource_field, log_group_arn):
    """Best-effort match of a policy Resource entry (string/list, may end in '*') against a log group ARN."""
    resources = resource_field if isinstance(resource_field, list) else [resource_field]
    lg_base = log_group_arn.rstrip("*").rstrip(":")
    for r in resources:
        if r == "*":
            return True
        r_base = r.rstrip("*").rstrip(":")
        if lg_base.startswith(r_base) or r_base.startswith(lg_base):
            return True
    return False


def get_public_statements(resource_policies):
    """Extract (resource_field, policy_name) for every Allow + public-principal + unrestricted statement."""
    public_statements = []
    for policy in resource_policies:
        policy_name = policy.get("policyName", "unknown")
        try:
            doc = json.loads(policy.get("policyDocument", "{}"))
        except (json.JSONDecodeError, TypeError):
            continue
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            if is_public_principal(stmt.get("Principal")) and not has_restrictive_condition(stmt):
                public_statements.append((stmt.get("Resource", "*"), policy_name))
    return public_statements


def evaluate_log_group(log_group_arn, public_statements):
    """Returns (is_compliant: bool, evidence: str)"""
    matching_policies = sorted({
        policy_name for resource_field, policy_name in public_statements
        if resource_matches_log_group(resource_field, log_group_arn)
    })
    if matching_policies:
        return False, (
            "Public (Principal=*, no restrictive condition) CloudWatch Logs resource "
            f"polic(y/ies) cover this log group: {', '.join(matching_policies)}"
        )
    return True, "No public/unrestricted CloudWatch Logs resource policy applies to this log group"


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
            logs_client = session.client("logs", region_name=region, config=BOTO_RETRY_CONFIG)
            resource_policies = describe_all_resource_policies(logs_client)
            public_statements = get_public_statements(resource_policies)

            lg_paginator = logs_client.get_paginator("describe_log_groups")
            log_groups = []
            for page in lg_paginator.paginate():
                log_groups.extend(page.get("logGroups", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": describe_client_error(e),
            })
            continue

        for lg in log_groups:
            lg_name = lg.get("logGroupName", "N/A")
            lg_arn = lg.get("arn", "N/A")

            total_checked += 1

            try:
                is_compliant, evidence = evaluate_log_group(lg_arn, public_statements)
            except Exception as e:
                skipped += 1
                results.append({
                    "Account": account_id,
                    "Region": region,
                    "ResourceId": lg_name,
                    "ResourceArn": lg_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not evaluate this log group: {e}",
                })
                continue

            if is_compliant:
                compliant += 1
                status = "COMPLIANT"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"

            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": lg_name,
                "ResourceArn": lg_arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"cloudwatch_log_group_public_access_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", default=None, help="IAM role ARN to assume")
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except ClientError as e:
        print(f"FATAL: Could not establish AWS session - {describe_client_error(e)}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_path = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL         : {CONTROL_NAME}")
    print(f"ACCOUNT         : {account_id}")
    print(f"TOTAL CHECKED   : {total_checked}")
    print(f"COMPLIANT       : {compliant}")
    print(f"NON-COMPLIANT   : {non_compliant}")
    print(f"SKIPPED         : {skipped}")
    print(f"OVERALL STATUS  : {overall}")
    print(f"CSV GENERATED   : {csv_path}")
    print("=" * 60)


if __name__ == "__main__":
    main()