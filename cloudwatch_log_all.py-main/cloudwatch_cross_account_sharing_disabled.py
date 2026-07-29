#!/usr/bin/env python3
"""
Control : CloudWatch does not allow cross-account sharing
Standard: CIS AWS Foundations / Custom
"""

import argparse
import csv
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch does not allow cross-account sharing"
CSV_FILENAME_PREFIX = "cw_no_cross_account_sharing"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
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
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def err_code(exc):
    """Extract error code string from a ClientError."""
    return exc.response["Error"]["Code"]


def is_cross_account_principal(principal, account_id):
    """
    Return True if the principal string refers to an AWS account or
    an assumed-role ARN that belongs to a DIFFERENT account.

    Covers:
      - bare account IDs          : "123456789012"
      - root ARNs                 : "arn:aws:iam::123456789012:root"
      - role / user ARNs          : "arn:aws:iam::123456789012:role/..."
      - assumed-role session ARNs : "arn:aws:sts::123456789012:assumed-role/..."
      - wildcard "*"              : always cross-account risk
    """
    if principal == "*":
        return True
    # bare account ID
    if principal.isdigit() and len(principal) == 12:
        return principal != account_id
    # ARN – extract account segment (field index 4 in colon-split)
    if principal.startswith("arn:"):
        parts = principal.split(":")
        if len(parts) >= 5:
            return parts[4] != account_id
    return False


def policy_allows_cross_account(policy_doc, account_id):
    """
    Inspect a resource-based policy document (dict) and return
    (is_violation, detail_string).

    A violation is any statement where:
      - Effect is Allow
      - at least one principal resolves to a different account
    """
    violations = []
    for stmt in policy_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})
        # Normalise to a flat list of principal strings
        if isinstance(principal, str):
            candidates = [principal]
        elif isinstance(principal, dict):
            candidates = []
            for v in principal.values():
                candidates.extend(v if isinstance(v, list) else [v])
        elif isinstance(principal, list):
            candidates = principal
        else:
            candidates = []

        cross = [p for p in candidates if is_cross_account_principal(p, account_id)]
        if cross:
            sid = stmt.get("Sid", "<no-sid>")
            violations.append(f"Sid '{sid}' allows principals: {', '.join(cross)}")

    if violations:
        return True, "; ".join(violations)
    return False, ""


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_region(session, region, account_id):
    results = []

    def row(resource_id, arn, status, evidence):
        return {
            "Account": account_id,
            "Region": region,
            "ResourceId": resource_id,
            "ResourceArn": arn,
            "Status": status,
            "Evidence": evidence,
        }

    # ── list all CloudWatch log groups ──────────────────────────────────────
    try:
        logs      = session.client("logs", region_name=region)
        paginator = logs.get_paginator("describe_log_groups")
        log_groups = [
            lg
            for page in paginator.paginate()
            for lg in page.get("logGroups", [])
        ]
    except ClientError as e:
        code = err_code(e)
        reason = (
            f"Access denied listing log groups: {code}"
            if code in ("AccessDeniedException", "UnauthorizedClient")
            else f"describe_log_groups error: {code}"
        )
        return [row("N/A", "N/A", "SKIPPED", reason)]

    if not log_groups:
        # No log groups → nothing to share → compliant by absence
        results.append(row("N/A", "N/A", "COMPLIANT",
                           "No CloudWatch log groups found in region; "
                           "no cross-account sharing possible"))
        return results

    # ── check resource policy on each log group ─────────────────────────────
    for lg in tqdm(log_groups, desc=f"  {region} log groups", leave=False):
        lg_name = lg.get("logGroupName", "N/A")
        lg_arn  = lg.get("arn", f"arn:aws:logs:{region}:{account_id}:log-group:{lg_name}")
        # Normalise ARN (AWS appends :* in some APIs)
        lg_arn  = lg_arn.rstrip(":*")

        try:
            policy_resp = logs.get_log_group_data_protection_policy(
                logGroupName=lg_name
            )
            # data-protection policies are not resource-based sharing policies;
            # fall through to describe_resource_policies below
        except ClientError:
            pass  # API may not exist in all regions/accounts – not relevant here

        # Resource-based policies are account-wide in CloudWatch Logs,
        # not per-log-group. Fetch once and cache per region (done below).
        # Per-log-group, we check whether the log group is referenced by any
        # cross-account resource policy.
        #
        # NOTE: We evaluate this per log group so each group gets its own row.
        results.append(("__NEEDS_RESOURCE_POLICY_CHECK__", lg_name, lg_arn))

    # ── fetch account-level resource policies once per region ───────────────
    try:
        policies_resp = logs.describe_resource_policies(limit=50)
        resource_policies = policies_resp.get("resourcePolicies", [])
    except ClientError as e:
        code = err_code(e)
        reason = (
            f"Access denied fetching resource policies: {code}"
            if code in ("AccessDeniedException", "UnauthorizedClient")
            else f"describe_resource_policies error: {code}"
        )
        # Replace placeholder rows with SKIPPED
        final = []
        for item in results:
            if isinstance(item, tuple) and item[0] == "__NEEDS_RESOURCE_POLICY_CHECK__":
                final.append(row(item[1], item[2], "SKIPPED", reason))
            else:
                final.append(item)
        return final

    # ── resolve placeholder rows ────────────────────────────────────────────
    import json
    final = []
    for item in results:
        if not (isinstance(item, tuple) and item[0] == "__NEEDS_RESOURCE_POLICY_CHECK__"):
            final.append(item)
            continue

        _, lg_name, lg_arn = item
        violations_for_group = []

        for rp in resource_policies:
            policy_name = rp.get("policyName", "<unnamed>")
            raw_doc     = rp.get("policyDocument", "{}")
            try:
                policy_doc = json.loads(raw_doc)
            except (ValueError, TypeError):
                continue

            violated, detail = policy_allows_cross_account(policy_doc, account_id)
            if violated:
                violations_for_group.append(
                    f"Resource policy '{policy_name}': {detail}"
                )

        if violations_for_group:
            final.append(row(lg_name, lg_arn, "NON_COMPLIANT",
                             "Cross-account sharing detected via resource policy – "
                             + "; ".join(violations_for_group)))
        else:
            final.append(row(lg_name, lg_arn, "COMPLIANT",
                             "No resource-based policy allows cross-account sharing "
                             "for this log group"))

    return final


def check_control(session):
    account_id = get_account_id(session)
    regions    = get_regions(session)

    all_results   = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\n  Regions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        for r in check_region(session, region, account_id):
            all_results.append(r)
            if r["Status"] == "COMPLIANT":
                compliant     += 1; total_checked += 1
            elif r["Status"] == "NON_COMPLIANT":
                non_compliant += 1; total_checked += 1
            else:
                skipped += 1

    return all_results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"{CSV_FILENAME_PREFIX}_{account_id}_{ts}.csv"
    fields   = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"AWS Compliance – {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    results, total_checked, compliant, non_compliant, skipped, account_id = (
        check_control(session)
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print(f"""
====================================================
  CONTROL  : {CONTROL_NAME}
  ACCOUNT  : {account_id}
----------------------------------------------------
  Total Checked  : {total_checked}
  Compliant      : {compliant}
  Non-Compliant  : {non_compliant}
  Skipped        : {skipped}
----------------------------------------------------
  Overall Status : {overall}
  CSV Generated  : {csv_file}
====================================================
""")


if __name__ == "__main__":
    main()