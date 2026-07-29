#!/usr/bin/env python3
"""
Control : Lightsail instance has automated snapshots enabled

Logic   :
  For every Lightsail instance in every enabled region,
  the AutoSnapshot add-on must be present and have status = "Enabled".

  Evaluation per instance:
    addOns list is empty
      → NON_COMPLIANT (AutoSnapshot never configured)
    addOns list has AutoSnapshot entry with status = "Enabled"
      → COMPLIANT
    addOns list has AutoSnapshot entry with status != "Enabled"
      (e.g. "Disabled", "Enabling", "Disabling", "Failed")
      → NON_COMPLIANT
    addOns list exists but has no AutoSnapshot entry at all
      → NON_COMPLIANT (other add-ons present but not AutoSnapshot)

  IMPORTANT Lightsail-specific API behaviours:
    1. Pagination uses 'nextPageToken' / 'pageToken' (NOT NextToken)
    2. Not all AWS regions support Lightsail
       → UnsupportedRegionException silently skipped
    3. ARN is directly in response as lowercase 'arn'
    4. Region is in instance['location']['regionName']
    5. addOns is a list — multiple add-ons can exist per instance
       → must scan the list for name == "AutoSnapshot" specifically
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME    = "Lightsail instance has automated snapshots enabled"
ADDON_NAME      = "AutoSnapshot"
ENABLED_STATUS  = "Enabled"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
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
def list_all_instances(client):
    """
    Paginate get_instances.
    Lightsail uses 'nextPageToken' / 'pageToken' — NOT NextToken.
    """
    instances = []
    kwargs    = {}
    while True:
        resp = client.get_instances(**kwargs)
        instances.extend(resp.get("instances", []))
        next_token = resp.get("nextPageToken")
        if not next_token:
            break
        kwargs["pageToken"] = next_token
    return instances


def get_auto_snapshot_addon(add_ons):
    """
    Scan the addOns list for the AutoSnapshot entry.
    Returns the addon dict if found, else None.
    """
    for addon in add_ons:
        if addon.get("name") == ADDON_NAME:
            return addon
    return None


def evaluate_instance(instance):
    """
    Returns (status, evidence, addon_status, snapshot_time).
    """
    add_ons       = instance.get("addOns", [])
    instance_name = instance.get("name", "N/A")
    blueprint     = instance.get("blueprintName", "N/A")
    bundle        = instance.get("bundleId", "N/A")
    state         = instance.get("state", {}).get("name", "N/A")

    auto_snap = get_auto_snapshot_addon(add_ons)

    # ── AutoSnapshot add-on not configured at all ──────────────────────
    if auto_snap is None:
        return (
            "NON_COMPLIANT",
            f"AutoSnapshot add-on is not configured for instance "
            f"'{instance_name}' (blueprint: {blueprint}, "
            f"bundle: {bundle}, state: {state}). "
            "Enable the AutoSnapshot add-on to create daily automatic "
            "backups of this instance.",
            "NOT_CONFIGURED",
            "N/A",
        )

    addon_status   = auto_snap.get("status", "N/A")
    snapshot_time  = auto_snap.get("snapshotTimeOfDay", "N/A")

    # ── AutoSnapshot enabled ───────────────────────────────────────────
    if addon_status == ENABLED_STATUS:
        return (
            "COMPLIANT",
            f"AutoSnapshot add-on is ENABLED for instance "
            f"'{instance_name}' (blueprint: {blueprint}, "
            f"bundle: {bundle}, state: {state}). "
            f"Daily snapshots scheduled at {snapshot_time} UTC.",
            addon_status,
            snapshot_time,
        )

    # ── AutoSnapshot exists but not enabled ───────────────────────────
    return (
        "NON_COMPLIANT",
        f"AutoSnapshot add-on status='{addon_status}' for instance "
        f"'{instance_name}' (blueprint: {blueprint}, "
        f"bundle: {bundle}, state: {state}). "
        f"Snapshot time configured as {snapshot_time} UTC but add-on "
        "is not active. Set AutoSnapshot status to Enabled to resume "
        "daily automated backups.",
        addon_status,
        snapshot_time,
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client    = session.client("lightsail", region_name=region)
            instances = list_all_instances(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            # Lightsail not available in this region — silently skip
            if code in ("UnsupportedRegionException",
                        "InvalidInputException",
                        "RegionDisabledException"):
                continue
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not instances:
            continue

        for instance in tqdm(instances, desc=f"  {region}", leave=False):
            inst_name  = instance.get("name", "N/A")
            inst_arn   = instance.get("arn", "N/A")
            blueprint  = instance.get("blueprintName", "N/A")
            bundle     = instance.get("bundleId", "N/A")
            inst_state = instance.get("state", {}).get("name", "N/A")
            inst_region = instance.get(
                "location", {}).get("regionName", region)

            status, evidence, addon_status, snapshot_time = \
                evaluate_instance(instance)

            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append(_row(
                account_id, inst_region, inst_name, inst_arn,
                blueprint, bundle, inst_state,
                addon_status, snapshot_time,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, inst_name, inst_arn,
         blueprint, bundle, state,
         addon_status, snapshot_time,
         status, evidence):
    return {
        "Account":           account,
        "Region":            region,
        "InstanceName":      inst_name,
        "ResourceArn":       inst_arn,
        "Blueprint":         blueprint,
        "Bundle":            bundle,
        "InstanceState":     state,
        "AutoSnapshotStatus": addon_status,
        "SnapshotTimeUTC":   snapshot_time,
        "Status":            status,
        "Evidence":          evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"lightsail_instance_automated_snapshots_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "InstanceName", "ResourceArn",
        "Blueprint", "Bundle", "InstanceState",
        "AutoSnapshotStatus", "SnapshotTimeUTC",
        "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: Lightsail instance has automated snapshots enabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()