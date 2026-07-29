#!/usr/bin/env python3
"""
Control : Redshift cluster has automatic version upgrade enabled

Logic   :
  For every Redshift cluster in every enabled region,
  AllowVersionUpgrade must be True.

  AllowVersionUpgrade = True  → COMPLIANT   ✅
  AllowVersionUpgrade = False → NON_COMPLIANT ❌

  What AllowVersionUpgrade does:
    When True, Amazon Redshift automatically applies major engine version
    upgrades to the cluster during its scheduled maintenance window.
    This ensures the latest security patches and bug fixes are applied
    without manual intervention.
    Default value: True (most clusters are compliant by default).
    When False: cluster stays on current version indefinitely until
    manually upgraded — accumulating security vulnerabilities.

  Important note:
    Upgrades happen during the cluster's PreferredMaintenanceWindow.
    The evidence surfaces the maintenance window so your senior knows
    when upgrades will actually apply.

  Single step — AllowVersionUpgrade is directly in describe_clusters
  response. No secondary API call needed.
  Clusters in 'deleting' or 'deleted' state are SKIPPED.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Redshift cluster has automatic version upgrade enabled"
SKIP_STATES  = {"deleting", "deleted"}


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
def list_all_clusters(client):
    """Paginate describe_clusters and return all cluster dicts."""
    clusters  = []
    paginator = client.get_paginator("describe_clusters")
    for page in paginator.paginate():
        clusters.extend(page.get("Clusters", []))
    return clusters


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
            client   = session.client("redshift", region_name=region)
            clusters = list_all_clusters(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not clusters:
            continue

        for cluster in tqdm(clusters, desc=f"  {region}", leave=False):
            cluster_id      = cluster.get("ClusterIdentifier", "N/A")
            cluster_state   = cluster.get("ClusterStatus", "N/A")
            cluster_version = cluster.get("ClusterVersion", "N/A")
            node_type       = cluster.get("NodeType", "N/A")
            num_nodes       = cluster.get("NumberOfNodes", "N/A")
            maintenance_win = cluster.get(
                "PreferredMaintenanceWindow", "N/A")
            allow_upgrade   = cluster.get("AllowVersionUpgrade", True)
            cluster_arn     = (
                f"arn:aws:redshift:{region}:{account_id}"
                f":cluster:{cluster_id}"
            )

            # Skip clusters being deleted
            if cluster_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, cluster_version,
                    str(allow_upgrade), maintenance_win,
                    "SKIPPED",
                    f"Cluster is in '{cluster_state}' state — skipping.",
                ))
                continue

            total_checked += 1

            if allow_upgrade:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"AllowVersionUpgrade=True for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, version: {cluster_version}, "
                    f"node: {node_type} x{num_nodes}). "
                    "Major engine version upgrades will be applied "
                    f"automatically during the maintenance window: "
                    f"{maintenance_win}."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"AllowVersionUpgrade=False for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, version: {cluster_version}, "
                    f"node: {node_type} x{num_nodes}). "
                    "The cluster will NOT receive major version upgrades "
                    "automatically. It will remain on version "
                    f"'{cluster_version}' indefinitely, accumulating "
                    "unpatched security vulnerabilities. Enable "
                    "AllowVersionUpgrade so upgrades apply during the "
                    f"maintenance window ({maintenance_win})."
                )

            results.append(_row(
                account_id, region, cluster_id, cluster_arn,
                cluster_state, cluster_version,
                str(allow_upgrade), maintenance_win,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, cluster_id, cluster_arn,
         cluster_state, cluster_version,
         allow_upgrade, maintenance_win, status, evidence):
    return {
        "Account":              account,
        "Region":               region,
        "ClusterIdentifier":    cluster_id,
        "ResourceArn":          cluster_arn,
        "ClusterState":         cluster_state,
        "ClusterVersion":       cluster_version,
        "AllowVersionUpgrade":  allow_upgrade,
        "MaintenanceWindow":    maintenance_win,
        "Status":               status,
        "Evidence":             evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"redshift_cluster_automatic_version_upgrade_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "ClusterIdentifier", "ResourceArn",
        "ClusterState", "ClusterVersion", "AllowVersionUpgrade",
        "MaintenanceWindow", "Status", "Evidence",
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
        description="Check: Redshift cluster has automatic version upgrade enabled"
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