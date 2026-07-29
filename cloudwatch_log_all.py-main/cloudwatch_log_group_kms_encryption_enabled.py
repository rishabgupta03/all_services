#!/usr/bin/env python3
"""
Control : CloudWatch log group is encrypted with an AWS KMS key
Standard: CIS AWS Foundations / Custom
"""

import argparse
import csv
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "CloudWatch log group is encrypted with an AWS KMS key"
CSV_FILENAME_PREFIX = "cw_log_group_kms_encrypted"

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


def kms_key_is_valid(kms_client, key_arn):
    """
    Return (is_valid, detail) where is_valid is True only when the KMS key:
      - exists and is accessible
      - is ENABLED
      - is a CUSTOMER managed key (key_manager == CUSTOMER)
        AWS-managed keys (aws/logs) do NOT satisfy CIS / most frameworks
    """
    try:
        meta = kms_client.describe_key(KeyId=key_arn)["KeyMetadata"]
    except ClientError as e:
        return False, f"KMS describe_key failed ({err_code(e)}): {key_arn}"

    state   = meta.get("KeyState", "")
    manager = meta.get("KeyManager", "")

    if state != "Enabled":
        return False, f"KMS key {key_arn} is not Enabled (state: {state})"
    if manager != "CUSTOMER":
        return False, (
            f"KMS key {key_arn} is {manager}-managed; "
            "only CUSTOMER-managed keys satisfy this control"
        )
    return True, f"Encrypted with CUSTOMER-managed KMS key: {key_arn}"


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
        return [row("N/A", "N/A", "SKIPPED",
                    "No CloudWatch log groups found in region")]

    # ── one KMS client per region (reused across log groups) ────────────────
    try:
        kms = session.client("kms", region_name=region)
    except ClientError as e:
        return [row("N/A", "N/A", "SKIPPED",
                    f"Cannot initialise KMS client: {err_code(e)}")]

    # ── evaluate each log group ─────────────────────────────────────────────
    for lg in tqdm(log_groups, desc=f"  {region} log groups", leave=False):
        lg_name = lg.get("logGroupName", "N/A")
        lg_arn  = (
            lg.get("arn", f"arn:aws:logs:{region}:{account_id}:log-group:{lg_name}")
            .rstrip(":*")
        )
        kms_key_id = lg.get("kmsKeyId")

        # ── no KMS key associated at all ────────────────────────────────────
        if not kms_key_id:
            results.append(row(lg_name, lg_arn, "NON_COMPLIANT",
                               "Log group has no KMS key associated"))
            continue

        # ── validate the associated KMS key ─────────────────────────────────
        try:
            valid, detail = kms_key_is_valid(kms, kms_key_id)
        except ClientError as e:
            results.append(row(lg_name, lg_arn, "SKIPPED",
                               f"KMS key validation error: {err_code(e)}"))
            continue

        status = "COMPLIANT" if valid else "NON_COMPLIANT"
        results.append(row(lg_name, lg_arn, status, detail))

    return results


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