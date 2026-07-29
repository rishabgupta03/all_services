#!/usr/bin/env python3
"""
Control : Redshift cluster is encrypted in transit

Logic   :
  Encryption in transit for Redshift is controlled by the parameter
  'require_ssl' in the cluster's parameter group — NOT a cluster-level
  field. This requires a three-step API flow.

  API flow:
    Step 1: describe_clusters
            → get ClusterParameterGroups per cluster
    Step 2: describe_cluster_parameters(ParameterGroupName)
            → scan for require_ssl parameter
    Step 3: require_ssl ParameterValue = 'true'  → COMPLIANT
            require_ssl ParameterValue = 'false' → NON_COMPLIANT

  Critical details:
    1. ParameterValue is a STRING 'true'/'false' not a boolean
    2. Default parameter group (default.redshift-1.0) always has
       require_ssl=false and CANNOT be edited → NON_COMPLIANT
    3. Cluster may have multiple parameter groups — check the one
       with ParameterApplyStatus = 'in-sync' (the active one)
    4. describe_cluster_parameters supports pagination via Marker
    5. Parameter 'require_ssl' may not appear in custom groups if
       it was never explicitly set — treat absence as 'false'
       (engine default is false)

  Clusters in 'deleting' or 'deleted' state are SKIPPED.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME  = "Redshift cluster is encrypted in transit"
SKIP_STATES   = {"deleting", "deleted"}
DEFAULT_PG    = "default.redshift-1.0"
SSL_PARAM     = "require_ssl"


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


def get_require_ssl(client, param_group_name):
    """
    Paginate describe_cluster_parameters and return
    the value of require_ssl as a string ('true'/'false')
    or None if not found.
    """
    kwargs = {"ParameterGroupName": param_group_name}
    while True:
        resp   = client.describe_cluster_parameters(**kwargs)
        for param in resp.get("Parameters", []):
            if param.get("ParameterName") == SSL_PARAM:
                return param.get("ParameterValue", "false").lower()
        marker = resp.get("Marker")
        if not marker:
            break
        kwargs["Marker"] = marker
    return None   # Parameter not found in this group


def get_active_param_group(cluster):
    """
    Return the parameter group name that is 'in-sync'.
    Falls back to the first parameter group if none is in-sync.
    """
    pg_list = cluster.get("ClusterParameterGroups", [])
    if not pg_list:
        return None, None
    for pg in pg_list:
        if pg.get("ParameterApplyStatus") == "in-sync":
            return pg.get("ParameterGroupName"), "in-sync"
    # fallback — use first group
    return pg_list[0].get("ParameterGroupName"), pg_list[0].get(
        "ParameterApplyStatus", "unknown")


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
            cluster_id    = cluster.get("ClusterIdentifier", "N/A")
            cluster_state = cluster.get("ClusterStatus", "N/A")
            node_type     = cluster.get("NodeType", "N/A")
            num_nodes     = cluster.get("NumberOfNodes", "N/A")
            cluster_arn   = (
                f"arn:aws:redshift:{region}:{account_id}"
                f":cluster:{cluster_id}"
            )

            # Skip clusters being deleted
            if cluster_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, "N/A", "N/A", "N/A",
                    "SKIPPED",
                    f"Cluster is in '{cluster_state}' state — skipping.",
                ))
                continue

            # ── Step 2: identify active parameter group ────────────────
            pg_name, pg_status = get_active_param_group(cluster)

            if not pg_name:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, "N/A", "N/A", "N/A",
                    "SKIPPED",
                    "No parameter group found for cluster — "
                    "unable to check require_ssl.",
                ))
                continue

            # ── Step 3: get require_ssl from parameter group ───────────
            try:
                ssl_value = get_require_ssl(client, pg_name)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, pg_name, "N/A", "N/A",
                    "SKIPPED",
                    f"describe_cluster_parameters failed "
                    f"for group '{pg_name}': {code}",
                ))
                continue

            # If parameter not found, engine default is false
            if ssl_value is None:
                ssl_value = "false"

            total_checked += 1
            is_default_pg = pg_name.startswith(DEFAULT_PG)

            if ssl_value == "true":
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"require_ssl=true in parameter group '{pg_name}' "
                    f"(status: {pg_status}) for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, "
                    f"node: {node_type} x{num_nodes}). "
                    "All client connections must use SSL/TLS encryption."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                default_note = (
                    " This is the DEFAULT parameter group which has "
                    "require_ssl=false and CANNOT be edited directly. "
                    "Create a custom parameter group with require_ssl=true "
                    "and associate it with the cluster."
                    if is_default_pg else
                    " Update require_ssl to 'true' in this parameter group "
                    "and reboot the cluster for the change to take effect."
                )
                evidence = (
                    f"require_ssl=false in parameter group '{pg_name}' "
                    f"(status: {pg_status}) for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, "
                    f"node: {node_type} x{num_nodes}). "
                    "Client connections are NOT required to use SSL — "
                    "data in transit is unencrypted and vulnerable to "
                    f"interception.{default_note}"
                )

            results.append(_row(
                account_id, region, cluster_id, cluster_arn,
                cluster_state, pg_name, pg_status, ssl_value,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, cluster_id, cluster_arn,
         cluster_state, param_group, pg_status,
         require_ssl, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "ClusterIdentifier": cluster_id,
        "ResourceArn":      cluster_arn,
        "ClusterState":     cluster_state,
        "ParameterGroup":   param_group,
        "PGApplyStatus":    pg_status,
        "RequireSSL":       require_ssl,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"redshift_cluster_encrypted_in_transit_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ClusterIdentifier", "ResourceArn",
        "ClusterState", "ParameterGroup", "PGApplyStatus",
        "RequireSSL", "Status", "Evidence",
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
        description="Check: Redshift cluster is encrypted in transit"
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