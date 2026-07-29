#!/usr/bin/env python3
"""
Control : documentdb_cluster_public_snapshot
Title   : DocumentDB manual cluster snapshot is not shared publicly
Service : Amazon DocumentDB (Cluster Snapshots)
Logic   : Only evaluates manual snapshots (SnapshotType == 'manual';
          automated snapshots cannot be shared and are not applicable).
          For each manual snapshot, describe its restore attributes -
          NON_COMPLIANT if the 'restore' attribute's AttributeValues
          contains 'all' (i.e. shared with every AWS account / public).
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "documentdb_cluster_public_snapshot"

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
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    code = e.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
        return f"Auth error ({code})"
    if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    return f"Error: {code}"


def add_row(results, account_id, region, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_manual_cluster_snapshots(client):
    """Manual DocumentDB cluster snapshots only (paginated)."""
    snapshots = []
    paginator = client.get_paginator("describe_db_cluster_snapshots")
    for page in paginator.paginate(SnapshotType="manual"):
        snapshots.extend(page.get("DBClusterSnapshots", []))
    return snapshots


def is_publicly_shared(client, snapshot_id):
    """Return True if the snapshot's 'restore' attribute includes 'all'."""
    resp = client.describe_db_cluster_snapshot_attributes(
        DBClusterSnapshotIdentifier=snapshot_id
    )
    attributes = resp.get("DBClusterSnapshotAttributesResult", {}).get("DBClusterSnapshotAttributes", [])
    for attr in attributes:
        if attr.get("AttributeName") == "restore" and "all" in attr.get("AttributeValues", []):
            return True
    return False


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("docdb", region_name=region)
            snapshots = list_manual_cluster_snapshots(client)
        except ClientError as e:
            skipped += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue

        for snap in snapshots:
            snapshot_id = snap["DBClusterSnapshotIdentifier"]
            arn = snap.get("DBClusterSnapshotArn", f"arn:aws:rds:{region}:{account_id}:cluster-snapshot:{snapshot_id}")
            total_checked += 1

            try:
                if is_publicly_shared(client, snapshot_id):
                    status = "NON_COMPLIANT"
                    evidence = "Manual cluster snapshot is shared publicly (restore attribute includes 'all')"
                    non_compliant += 1
                else:
                    status = "COMPLIANT"
                    evidence = "Manual cluster snapshot is not shared publicly"
                    compliant += 1

            except ClientError as e:
                total_checked -= 1
                skipped += 1
                status, evidence = "SKIPPED", classify_error(e)

            add_row(results, account_id, region, snapshot_id, arn, status, evidence)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
