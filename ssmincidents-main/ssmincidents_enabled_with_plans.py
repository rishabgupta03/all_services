#!/usr/bin/env python3
"""
Control: SSM Incident Manager replication set is ACTIVE and has at least
one response plan.

Unlike most controls in this set, an Incident Manager replication set is a
single account-wide resource (not per-region) - an account can have at most
one replication set, though it spans a set of regions defined within it.
This script therefore produces a single result for the account rather than
looping per-region resources.

The ssm-incidents API can be called from any supported region and returns
the same account-wide replication set info. This script tries a preferred
region first (us-east-1), then falls back to trying other enabled regions
if that call fails.

Checks:
  1. A replication set exists for the account.
  2. Its status is ACTIVE.
  3. At least one response plan exists (response plans replicate across
     all regions in the replication set, so they are visible from any of
     those regions).
"""

import boto3
import argparse
import csv
from datetime import datetime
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


def get_working_client(session, regions, preferred_region="us-east-1"):
    """
    Returns a working ssm-incidents client by trying the preferred region
    first, then falling back through the enabled region list. Returns
    (client, region, error_evidence_or_None).
    """
    ordered_regions = [preferred_region] + [r for r in regions if r != preferred_region]

    last_error_evidence = None
    for region in ordered_regions:
        try:
            client = session.client("ssm-incidents", region_name=region)
            client.list_replication_sets()  # cheap call to confirm connectivity/permissions
            return client, region, None
        except ClientError as e:
            code, evidence = error_evidence(e)
            last_error_evidence = evidence
            continue

    return None, None, last_error_evidence


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 1
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nLocating a working Incident Manager (ssm-incidents) endpoint...\n")
    client, working_region, connect_error = get_working_client(session, regions)

    if client is None:
        skipped += 1
        total_checked -= 1
        results.append({
            "Region": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": f"Could not reach Incident Manager API in any region: {connect_error}"
        })
        return results, total_checked, compliant, non_compliant, skipped

    try:
        replication_sets = client.list_replication_sets().get("replicationSetArns", [])
    except ClientError as e:
        code, evidence = error_evidence(e)
        skipped += 1
        total_checked -= 1
        results.append({
            "Region": working_region,
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": evidence
        })
        return results, total_checked, compliant, non_compliant, skipped

    if not replication_sets:
        non_compliant += 1
        results.append({
            "Region": working_region,
            "ResourceArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": "No Incident Manager replication set is configured for this account"
        })
        return results, total_checked, compliant, non_compliant, skipped

    replication_set_arn = replication_sets[0]

    try:
        detail = client.get_replication_set(arn=replication_set_arn)["replicationSet"]
    except ClientError as e:
        code, evidence = error_evidence(e)
        skipped += 1
        total_checked -= 1
        results.append({
            "Region": working_region,
            "ResourceArn": replication_set_arn,
            "Status": "SKIPPED",
            "Evidence": evidence
        })
        return results, total_checked, compliant, non_compliant, skipped

    rs_status = detail.get("status", "UNKNOWN")
    region_names = list(detail.get("regionMap", {}).keys())

    if rs_status != "ACTIVE":
        non_compliant += 1
        results.append({
            "Region": working_region,
            "ResourceArn": replication_set_arn,
            "Status": "NON_COMPLIANT",
            "Evidence": f"Replication set status is '{rs_status}', expected ACTIVE (regions: {', '.join(region_names)})"
        })
        return results, total_checked, compliant, non_compliant, skipped

    # --- Replication set is ACTIVE; now check for at least one response plan ---
    try:
        plan_paginator = client.get_paginator("list_response_plans")
        response_plans = []
        for page in plan_paginator.paginate():
            response_plans.extend(page.get("responsePlanSummaries", []))
    except ClientError as e:
        code, evidence = error_evidence(e)
        skipped += 1
        total_checked -= 1
        results.append({
            "Region": working_region,
            "ResourceArn": replication_set_arn,
            "Status": "SKIPPED",
            "Evidence": f"Replication set is ACTIVE but could not list response plans: {evidence}"
        })
        return results, total_checked, compliant, non_compliant, skipped

    if response_plans:
        compliant += 1
        results.append({
            "Region": working_region,
            "ResourceArn": replication_set_arn,
            "Status": "COMPLIANT",
            "Evidence": (
                f"Replication set is ACTIVE (regions: {', '.join(region_names)}) "
                f"with {len(response_plans)} response plan(s) defined"
            )
        })
    else:
        non_compliant += 1
        results.append({
            "Region": working_region,
            "ResourceArn": replication_set_arn,
            "Status": "NON_COMPLIANT",
            "Evidence": (
                f"Replication set is ACTIVE (regions: {', '.join(region_names)}) "
                f"but no response plan is defined"
            )
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"incident_manager_replication_set_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Incident Manager replication set is ACTIVE and has at least one response plan."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Incident Manager - Replication Set ACTIVE With Response Plan"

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
