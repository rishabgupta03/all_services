#!/usr/bin/env python3
"""
Control     : Neptune DB cluster snapshot is not publicly shared
Description : For every enabled region, lists all Neptune cluster snapshots
              via describe_db_cluster_snapshots filtered by engine=neptune,
              then checks each manual snapshot's restore attribute via
              describe_db_cluster_snapshot_attributes.

              A snapshot is publicly shared if the "restore" attribute's
              AttributeValues list contains "all". This means any AWS
              account can restore from it without explicit permission.

              Evaluation by snapshot type:
              - manual    : checked for public sharing → COMPLIANT /
                            NON_COMPLIANT
              - automated : cannot be shared publicly by AWS design →
                            SKIPPED (out of scope), not counted in
                            total_checked
              - shared    : snapshots shared TO this account from another
                            account → SKIPPED (out of scope)

              Note: describe_db_cluster_snapshot_attributes is called once
              per manual snapshot - call volume scales with manual snapshot
              count. Automated snapshots are excluded at the API level
              using the snapshot-type filter to minimise call volume.

              Note: Neptune uses a non-standard endpoint pattern (RDS API)
              so get_available_regions("neptune") is unreliable. This
              script scans all opted-in regions and lets unreachable ones
              fall into clean SKIPPED rows via BotoCoreError handling.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Neptune DB Cluster Snapshot Is Not Publicly Shared"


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
    """
    All opted-in regions enabled for this account. Neptune uses a
    non-standard endpoint pattern (RDS API) so get_available_regions
    ("neptune") is unreliable - scan all opted-in regions and handle
    unreachable ones as SKIPPED via BotoCoreError.
    """
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def explain_error(e, action=""):
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_manual_neptune_snapshots(neptune_client):
    """
    Paginate describe_db_cluster_snapshots filtered to engine=neptune
    and snapshot-type=manual. Filtering at the API level avoids pulling
    automated snapshots (which cannot be public) into memory.
    """
    snapshots = []
    paginator = neptune_client.get_paginator("describe_db_cluster_snapshots")
    for page in paginator.paginate(
        Filters=[
            {"Name": "engine",        "Values": ["neptune"]},
            {"Name": "snapshot-type", "Values": ["manual"]},
        ]
    ):
        snapshots.extend(page.get("DBClusterSnapshots", []))
    return snapshots


def is_publicly_shared(neptune_client, snapshot_id):
    """
    Calls describe_db_cluster_snapshot_attributes and checks whether the
    "restore" attribute contains "all" - the AWS marker for a public
    snapshot. Returns (is_public: bool, restore_values: list).
    """
    response = neptune_client.describe_db_cluster_snapshot_attributes(
        DBClusterSnapshotIdentifier=snapshot_id
    )
    attributes = (
        response
        .get("DBClusterSnapshotAttributesResult", {})
        .get("DBClusterSnapshotAttributes", [])
    )
    for attr in attributes:
        if attr.get("AttributeName") == "restore":
            values = attr.get("AttributeValues", [])
            return "all" in values, values
    return False, []


def public_sharing_status(snapshot, restore_values, is_public):
    """
    Returns (status: str, evidence: str).
    Shows who the snapshot is shared with for full context.
    """
    snapshot_id    = snapshot.get("DBClusterSnapshotIdentifier", "unknown")
    cluster_id     = snapshot.get("DBClusterIdentifier",         "unknown")
    snapshot_status = snapshot.get("Status", "unknown")
    created_time   = str(snapshot.get("SnapshotCreateTime", "unknown"))[:10]

    shared_with = ", ".join(restore_values) if restore_values else "nobody"

    if is_public:
        return (
            "NON_COMPLIANT",
            f"Snapshot '{snapshot_id}' (cluster: '{cluster_id}', "
            f"created: {created_time}, status: {snapshot_status}) "
            f"is PUBLICLY shared - restore attribute contains 'all', "
            f"meaning any AWS account can restore from it. "
            f"Full restore attribute values: {shared_with}",
        )

    return (
        "COMPLIANT",
        f"Snapshot '{snapshot_id}' (cluster: '{cluster_id}', "
        f"created: {created_time}, status: {snapshot_status}) "
        f"is not publicly shared - "
        + (
            f"shared with specific account(s): {shared_with}"
            if restore_values
            else "not shared with any account"
        ),
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            neptune = session.client("neptune", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            snapshots = list_manual_neptune_snapshots(neptune)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(
                    e, "neptune:DescribeDBClusterSnapshots"
                ),
            })
            continue

        for snapshot in snapshots:
            snapshot_id  = snapshot.get("DBClusterSnapshotIdentifier", "N/A")
            snapshot_arn = snapshot.get("DBClusterSnapshotArn") or (
                f"arn:aws:rds:{region}:{account_id}:"
                f"cluster-snapshot:{snapshot_id}"
            )

            try:
                is_public, restore_values = is_publicly_shared(
                    neptune, snapshot_id
                )
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region":      region,
                    "ResourceId":  snapshot_id,
                    "ResourceArn": snapshot_arn,
                    "Status":      "SKIPPED",
                    "Evidence":    explain_error(
                        e,
                        "neptune:DescribeDBClusterSnapshotAttributes",
                    ),
                })
                continue

            total_checked += 1
            status, evidence = public_sharing_status(
                snapshot, restore_values, is_public
            )

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  snapshot_id,
                "ResourceArn": snapshot_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"neptune_cluster_snapshot_not_public_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
            ],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO MANUAL NEPTUNE CLUSTER SNAPSHOTS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (manual snapshots only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()