#!/usr/bin/env python3
"""
Control      : AWS Security Hub is enabled with standards or integrations
               configured
Description  : Scans all enabled regions and, for each region, determines
               whether Security Hub is enabled, and if so, whether at least
               one security standard is subscribed to and/or at least one
               product integration is configured.

Logic (per region):
  1. Call describe_hub().
       - If this fails with InvalidAccessException / ResourceNotFoundException
         -> Security Hub is simply not enabled in this region -> NON_COMPLIANT.
       - Any other ClientError/BotoCoreError is treated as a genuine failure
         and routed to SKIPPED (region could not be evaluated).
  2. If describe_hub() succeeds, Security Hub is enabled. Then:
       - get_enabled_standards()            -> list of subscribed standards
       - list_enabled_products_for_import() -> list of enabled integrations
     If at least one standard OR at least one integration is present
       -> COMPLIANT
     If Security Hub is enabled but neither is configured
       -> NON_COMPLIANT ("enabled but not actually being used")

  Note: Unlike the OpenSearch controls, Security Hub is a single
  account+region level service (not a list of individual resources), so this
  control produces exactly one evaluated row per region rather than one row
  per resource.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "Security Hub - Enabled With Standards or Integrations Configured"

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
NOT_ENABLED_ERROR_CODES = {"InvalidAccessException", "ResourceNotFoundException"}


def classify_error(e):
    """
    Turns a ClientError/BotoCoreError into a short, human-readable
    evidence string in one place, instead of a large if/else block
    at every call site.
    """
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "UnknownError")
        friendly = {
            "AccessDeniedException": "Access denied - insufficient IAM permissions",
            "UnrecognizedClientException": "Invalid or expired credentials",
            "ThrottlingException": "Request throttled by AWS API",
            "ValidationException": "Invalid request parameters",
        }
        return friendly.get(code, f"AWS Error [{code}]")
    return f"Unexpected error: {str(e)}"


def build_hub_arn(hub_response, region, account_id):
    return hub_response.get("HubArn", f"arn:aws:securityhub:{region}:{account_id}:hub/default")


def evaluate_security_hub(client, region, account_id):
    """
    Returns (status, resource_arn, evidence) for a single region.
    Deliberately lets any error OTHER than "Security Hub not enabled"
    propagate up, so the caller's generic except block routes it to
    SKIPPED with a classified reason.
    """
    try:
        hub = client.describe_hub()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in NOT_ENABLED_ERROR_CODES:
            return (
                "NON_COMPLIANT",
                "N/A",
                "Security Hub is not enabled in this region"
            )
        raise

    hub_arn = build_hub_arn(hub, region, account_id)

    standards = client.get_enabled_standards().get("StandardsSubscriptions", [])
    active_standards = [s for s in standards if s.get("StandardsStatus") in ("READY", "ENABLED")]

    integrations = client.list_enabled_products_for_import().get("ProductSubscriptions", [])

    if active_standards or integrations:
        evidence = (
            f"Security Hub is enabled with {len(active_standards)} standard(s) "
            f"and {len(integrations)} integration(s) configured"
        )
        return "COMPLIANT", hub_arn, evidence

    return (
        "NON_COMPLIANT",
        hub_arn,
        "Security Hub is enabled but no standards or integrations are configured"
    )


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
            client = session.client("securityhub", region_name=region)
            status, resource_arn, evidence = evaluate_security_hub(client, region, account_id)
            total_checked += 1

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region,
                "ResourceId": f"SecurityHub-{region}",
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": f"SecurityHub-{region}",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def generate_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"securityhub_enabled_standards_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="Audit: Security Hub Enabled With Standards or Integrations Configured")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id_preview = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id_preview}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = generate_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall_status}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
