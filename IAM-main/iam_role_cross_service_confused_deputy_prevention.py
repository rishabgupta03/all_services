#!/usr/bin/env python3
"""
Control:  iam_role_cross_service_confused_deputy_prevention
Title:    IAM service role prevents cross-service confused deputy attack
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_ID = "iam_role_cross_service_confused_deputy_prevention"
CONTROL_TITLE = "IAM service role prevents cross-service confused deputy attack"

# Condition keys AWS documents as the standard confused-deputy
# mitigation for service-principal trust policies.
SOURCE_RESTRICTING_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "aws:sourceorgpaths"}

# Prowler's actual check (iam_role_cross_service_confused_deputy_prevention.py)
# scopes this control to service roles ONLY, and explicitly excludes AWS
# service-linked roles:
#
#   if role.is_service_role and "aws-service-role" not in role.arn:
#
# The comment in Prowler's source explains why: "avoid Service Linked
# Roles since the trust relationship cannot be changed" - SLRs are
# created and owned by AWS itself (e.g. AWSServiceRoleForOrganizations,
# AWSServiceRoleForRDS), their trust policy can't be edited by the
# account owner, and AWS deliberately doesn't attach source-restricting
# conditions to them. Counting them inflates Total Checked without
# giving you anything actionable to remediate.
SERVICE_LINKED_ROLE_MARKER = "aws-service-role"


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
# IAM is a global service - roles and their trust policies are not
# region-scoped, so this scans once against the global IAM endpoint
# instead of looping over get_regions(). A single "global" pseudo-
# region keeps the CSV shape identical to the regional scripts.

GLOBAL_REGION = "global"


# ==================================================
# HELPERS
# ==================================================

def classify_error(error):
    """Turn a ClientError into a short, human-readable evidence string."""
    code = error.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
        return f"Access denied ({code})"
    return f"API error ({code})"


def list_all_roles(iam):
    roles = []
    paginator = iam.get_paginator("list_roles")
    for page in paginator.paginate():
        roles.extend(page.get("Roles", []))
    return roles


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def get_service_principals(statement):
    principal = statement.get("Principal", {})
    if not isinstance(principal, dict):
        return []
    services = principal.get("Service")
    return _as_list(services)


def is_service_linked_role(role_arn):
    """Mirror Prowler's exclusion: "aws-service-role" not in role.arn.

    AWS service-linked role ARNs always look like:
      arn:aws:iam::<account>:role/aws-service-role/<service>.amazonaws.com/<RoleName>
    Regular customer-created service roles never contain this path segment.
    """
    return SERVICE_LINKED_ROLE_MARKER in role_arn


def statement_has_source_condition(statement):
    condition = statement.get("Condition") or {}
    found_keys = set()
    for _operator, kv in condition.items():
        for key in kv.keys():
            found_keys.add(key.lower())
    return bool(found_keys & SOURCE_RESTRICTING_KEYS)


def evaluate_confused_deputy(trust_document):
    """Return (applicable, is_compliant, evidence).

    Not every role is a "service role" - this control only applies to
    roles whose trust policy grants sts:AssumeRole to an AWS service
    principal. Roles trusted only by IAM users/accounts/federated
    identities are out of scope for this specific check.
    """
    statements = _as_list(trust_document.get("Statement"))
    service_statements = [
        (s, get_service_principals(s))
        for s in statements
        if s.get("Effect") == "Allow" and get_service_principals(s)
    ]

    if not service_statements:
        return False, None, "Trust policy does not grant assume-role to an AWS service principal"

    unprotected_services = set()
    for statement, services in service_statements:
        if not statement_has_source_condition(statement):
            unprotected_services.update(services)

    if unprotected_services:
        evidence = (
            f"Trust policy allows {sorted(unprotected_services)} to assume this role without "
            "a source-restricting condition (aws:SourceArn / aws:SourceAccount / aws:SourceOrgID)"
        )
        return True, False, evidence

    return True, True, "All service-principal trust statements include a source-restricting condition"


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id = get_account_id(session)
    iam = session.client("iam", region_name="us-east-1")  # IAM API endpoint is global

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0
    excluded_service_linked = 0

    try:
        roles = list_all_roles(iam)
    except ClientError as e:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e),
        })
        return results, 0, 0, 0, 1, 0

    for role in tqdm(roles, desc="Checking service roles for confused deputy protection"):
        role_name = role["RoleName"]
        role_arn = role.get("Arn", f"arn:aws:iam::{account_id}:role/{role_name}")

        # Match Prowler exactly: skip AWS service-linked roles. Their
        # trust policy is owned and managed by AWS, so it can't be
        # remediated and isn't in scope for this control.
        if is_service_linked_role(role_arn):
            excluded_service_linked += 1
            continue

        try:
            trust_document = role.get("AssumeRolePolicyDocument", {})
            applicable, is_compliant, evidence = evaluate_confused_deputy(trust_document)

            if not applicable:
                # Not a service role - out of scope for this control.
                continue

            total_checked += 1
            if is_compliant:
                status = "COMPLIANT"
                compliant += 1
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1

        except ClientError as e:
            total_checked += 1
            status = "SKIPPED"
            evidence = classify_error(e)
            skipped += 1

        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": role_name,
            "ResourceArn": role_arn,
            "Status": status,
            "Evidence": evidence,
        })

    if total_checked == 0:
        results.append({
            "Region": GLOBAL_REGION,
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "COMPLIANT",
            "Evidence": "No roles with an AWS service principal in their trust policy were found",
        })
        total_checked = 1
        compliant = 1

    return results, total_checked, compliant, non_compliant, skipped, excluded_service_linked


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_ID}")
    print(f"TITLE:   {CONTROL_TITLE}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped, excluded_service_linked = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    filename = write_csv(results, account_id)

    print("\n" + "-" * 60)
    print(f"Total Checked           : {total_checked}")
    print(f"Compliant               : {compliant}")
    print(f"Non-Compliant           : {non_compliant}")
    print(f"Skipped                 : {skipped}")
    print(f"Excluded (service-linked): {excluded_service_linked}")
    print(f"Overall Status          : {overall}")
    print(f"CSV Report              : {filename}")
    print("-" * 60)


if __name__ == "__main__":
    main()
