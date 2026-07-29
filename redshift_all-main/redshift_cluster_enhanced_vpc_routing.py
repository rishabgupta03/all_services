#!/usr/bin/env python3
"""
Control : Redshift cluster has enhanced VPC routing enabled

Logic   :
  For every Redshift cluster in every enabled region,
  EnhancedVpcRouting must be True.

  EnhancedVpcRouting = True  → COMPLIANT   ✅
  EnhancedVpcRouting = False → NON_COMPLIANT ❌
  No VpcId (non-VPC cluster) → SKIPPED (Enhanced VPC Routing requires VPC)

  What Enhanced VPC Routing does:
    Forces ALL COPY and UNLOAD traffic between the Redshift cluster
    and Amazon S3 (or other data sources) to flow through your VPC
    instead of over the public internet.
    This enables:
      - VPC Flow Logs to capture all cluster data traffic
      - Security Groups and NACLs to control data traffic
      - VPC endpoints (PrivateLink) for private S3 access
      - No data leaving the AWS private network

    Without it: COPY/UNLOAD traffic goes over the public internet
    even if the cluster is in a private subnet.

  Default value: False — must be explicitly enabled.
  Requirement: Cluster must be in a VPC (have a VpcId).
               Classic (non-VPC) clusters cannot use this feature.

  Single step — EnhancedVpcRouting and VpcId are directly in
  describe_clusters response. No secondary API call needed.
  Clusters in 'deleting' or 'deleted' state are SKIPPED.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Redshift cluster has enhanced VPC routing enabled"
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
            cluster_id       = cluster.get("ClusterIdentifier", "N/A")
            cluster_state    = cluster.get("ClusterStatus", "N/A")
            node_type        = cluster.get("NodeType", "N/A")
            num_nodes        = cluster.get("NumberOfNodes", "N/A")
            vpc_id           = cluster.get("VpcId", "")
            enhanced_routing = cluster.get("EnhancedVpcRouting", False)
            cluster_arn      = (
                f"arn:aws:redshift:{region}:{account_id}"
                f":cluster:{cluster_id}"
            )

            # Skip clusters being deleted
            if cluster_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, vpc_id or "N/A",
                    str(enhanced_routing), "N/A",
                    "SKIPPED",
                    f"Cluster is in '{cluster_state}' state — skipping.",
                ))
                continue

            # Non-VPC clusters cannot use Enhanced VPC Routing
            if not vpc_id:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, "NO-VPC",
                    str(enhanced_routing), "N/A",
                    "SKIPPED",
                    f"Cluster '{cluster_id}' is not in a VPC "
                    "(classic cluster). Enhanced VPC Routing requires "
                    "the cluster to be in a VPC. Migrate to VPC first.",
                ))
                continue

            total_checked += 1

            if enhanced_routing:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"EnhancedVpcRouting=True for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, vpc: {vpc_id}, "
                    f"node: {node_type} x{num_nodes}). "
                    "All COPY and UNLOAD traffic is routed through the VPC, "
                    "enabling VPC Flow Logs, security groups, and NACLs "
                    "to monitor and control cluster data traffic."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"EnhancedVpcRouting=False for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, vpc: {vpc_id}, "
                    f"node: {node_type} x{num_nodes}). "
                    "COPY and UNLOAD traffic between this cluster and S3 "
                    "flows over the public internet instead of through the VPC. "
                    "Enable Enhanced VPC Routing to force all data traffic "
                    "through the VPC for better security and observability."
                )

            results.append(_row(
                account_id, region, cluster_id, cluster_arn,
                cluster_state, vpc_id,
                str(enhanced_routing), "N/A",
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, cluster_id, cluster_arn,
         cluster_state, vpc_id, enhanced_routing,
         notes, status, evidence):
    return {
        "Account":            account,
        "Region":             region,
        "ClusterIdentifier":  cluster_id,
        "ResourceArn":        cluster_arn,
        "ClusterState":       cluster_state,
        "VpcId":              vpc_id,
        "EnhancedVpcRouting": enhanced_routing,
        "Status":             status,
        "Evidence":           evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"redshift_cluster_enhanced_vpc_routing_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ClusterIdentifier", "ResourceArn",
        "ClusterState", "VpcId", "EnhancedVpcRouting",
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
        description="Check: Redshift cluster has enhanced VPC routing enabled"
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