#!/usr/bin/env python3

"""
Check ID : rds_instance_critical_event_subscription
Title    : RDS instance event subscription is enabled for maintenance, configuration change, and failure categories

NOTE: Event subscriptions in RDS are a REGIONAL construct, not a per-instance
one - a single subscription (with an empty SourceIdsList) covers every
db-instance in that region/account automatically. So this control is
evaluated once PER REGION: "does this region have at least one enabled
event subscription, of source type db-instance, with no source-id
restriction, covering all three required categories?" - not once per
DB instance.
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS instance event subscription is enabled for maintenance, configuration change, and failure categories"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_instance_critical_event_subscription-audit"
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

def error_code(exc):
    """Pull a clean error code out of a ClientError, fallback to str(exc)."""
    try:
        return exc.response["Error"]["Code"]
    except Exception:
        return str(exc)


REQUIRED_CATEGORIES = {"maintenance", "configuration change", "failure"}


def region_is_covered(subscriptions):
    """
    A region is covered when at least one subscription is:
      - Enabled
      - SourceType is db-instance (or unset, meaning "all source types")
      - SourceIdsList is empty (i.e. NOT scoped to a handful of instances -
        it must apply account/region-wide to protect every instance,
        including ones created later)
      - EventCategoriesList is empty (means "all categories") OR is a
        superset of the required categories
    Returns (is_covered, matching_subscription_name_or_None).
    """
    for sub in subscriptions:
        if not sub.get("Enabled"):
            continue
        if sub.get("SourceType") not in ("db-instance", None, ""):
            continue
        if sub.get("SourceIdsList"):
            continue  # scoped to specific instances only - doesn't cover the region

        categories = set(sub.get("EventCategoriesList", []))
        if not categories or REQUIRED_CATEGORIES.issubset(categories):
            return True, sub.get("CustSubscriptionId", "N/A")

    return False, None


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

        resource_id = region
        resource_arn = f"arn:aws:rds:{region}:{account_id}:*"

        try:
            client = session.client("rds", region_name=region)

            inst_paginator = client.get_paginator("describe_db_instances")
            instances = []
            for page in inst_paginator.paginate():
                instances.extend(page.get("DBInstances", []))

            sub_paginator = client.get_paginator("describe_event_subscriptions")
            subscriptions = []
            for page in sub_paginator.paginate():
                subscriptions.extend(page.get("EventSubscriptionsList", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": f"Could not list instances or event subscriptions: {error_code(e)}"
            })
            continue

        total_checked += 1

        if not instances:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": "No RDS instances present in this region - control not applicable"
            })
            continue

        is_covered, sub_name = region_is_covered(subscriptions)

        if is_covered:
            compliant += 1
            status = "COMPLIANT"
            evidence = (
                f"Region has {len(instances)} DB instance(s), covered by enabled "
                f"event subscription '{sub_name}' for maintenance/config-change/failure events"
            )
        else:
            non_compliant += 1
            status = "NON_COMPLIANT"
            evidence = (
                f"Region has {len(instances)} DB instance(s) but no enabled, region-wide "
                f"event subscription covers all required categories"
            )

        results.append({
            "Region": region,
            "ResourceId": resource_id,
            "ResourceArn": resource_arn,
            "Status": status,
            "Evidence": evidence
        })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"rds_instance_critical_event_subscription_{account_id}.csv"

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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {CONTROL_NAME}")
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
