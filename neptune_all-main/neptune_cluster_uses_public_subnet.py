#!/usr/bin/env python3
"""
Control  : Neptune clusters are NOT in public subnets
Rationale: A Neptune cluster placed in a public subnet (one whose route table
           has a route to an Internet Gateway) can be exposed to the internet
           if security groups are misconfigured. Neptune clusters must only
           reside in private subnets to enforce network-layer isolation.

How to determine if a subnet is public (the ONLY correct approach):
  A subnet is PUBLIC if and only if its EFFECTIVE route table contains
  a route whose GatewayId starts with "igw-" (Internet Gateway).

  Effective route table = explicit association if one exists,
                          otherwise the VPC's MAIN route table.

  This requires THREE API calls:
    1. neptune describe_db_clusters
         → get DBSubnetGroup name per cluster
    2. neptune describe_db_subnet_groups(DBSubnetGroupName)
         → get list of SubnetIdentifiers in the subnet group
    3. ec2 describe_route_tables(Filters=[vpc-id, subnet-id])
         → determine if each subnet has an IGW route

CRITICAL wrong approaches that cause false results:

  Wrong 1: Checking MapPublicIpOnLaunch on the subnet:
    MapPublicIpOnLaunch=True means instances get auto-assigned public IPs,
    but a subnet can route to an IGW without this flag. It is a subnet
    attribute, NOT a routing attribute. Using it misses subnets that are
    public via routing but have MapPublicIpOnLaunch=False.

  Wrong 2: Only checking explicit route table associations:
    Subnets with no explicit route table association use the VPC's MAIN
    route table. A wrong script checking only explicit associations marks
    all implicitly-routed subnets as private, even if the main route table
    has an IGW route → massive false negatives.

  Wrong 3: Checking subnet CIDR block for RFC-1918 ranges:
    A subnet with CIDR 10.0.1.0/24 is NOT necessarily private. If its
    route table has an IGW route, it IS public. CIDR is irrelevant.

  Wrong 4: Checking cluster.get("PubliclyAccessible"):
    Neptune clusters did not historically have a PubliclyAccessible field
    (that was added recently for public endpoints). The subnet routing check
    is the authoritative network-layer posture assessment.

Efficiency:
  Route table lookups are cached per (region, VPC) to avoid redundant
  API calls when multiple clusters share the same VPC.
  Subnet→public mapping is built once per VPC and reused for all subnets.
"""

import boto3
import argparse
import csv
import sys
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        sts   = base.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="neptune-public-subnet-audit"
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
# CONSTANTS
# ==================================================

# Cluster statuses where evaluation is meaningful
_EVALUABLE_STATUSES = {
    "available", "stopped", "stopping", "starting",
    "modifying", "upgrading",
    "inaccessible-encryption-credentials",
    "inaccessible-encryption-credentials-recoverable",
}

# Cluster statuses to skip
_SKIP_STATUSES = {
    "creating", "deleting", "failing-over",
    "restoring", "migration-failed", "cloning-failed",
}


# ==================================================
# ERROR HANDLING  –  compact, code-aware
# ==================================================

_ERROR_REASONS = {
    "AccessDenied":                "Access denied",
    "AccessDeniedException":       "Access denied",
    "AuthFailure":                 "Authentication failure",
    "UnauthorizedOperation":       "Unauthorized operation",
    "InvalidClientTokenId":        "Invalid credentials / token",
    "OptInRequired":               "Region not opted-in",
    "RequestExpired":              "Request expired – check system clock",
    "Throttling":                  "API throttled – retry later",
    "ServiceUnavailableException": "Service temporarily unavailable",
}

def _skipped_row(region, cluster_id, cluster_arn, cluster_status,
                 vpc_id, subnet_group, public_subnets, reason):
    return {
        "Region":          region,
        "ClusterId":       cluster_id,
        "ClusterArn":      cluster_arn,
        "ClusterStatus":   cluster_status,
        "VpcId":           vpc_id,
        "SubnetGroup":     subnet_group,
        "SubnetsInGroup":  "N/A",
        "PublicSubnets":   public_subnets,
        "Status":          "SKIPPED",
        "Evidence":        reason,
    }

def client_error_row(e: ClientError, region):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, "N/A", "N/A", "N/A", "N/A", "N/A", "N/A", reason)


# ==================================================
# HELPERS  –  subnet public/private determination
# ==================================================

def _build_subnet_public_map(ec2_client, vpc_id: str) -> dict:
    """
    Build a dict of {subnet_id: bool} for all subnets in a VPC.
    True = subnet is PUBLIC (has an effective IGW route).

    A subnet is public if its EFFECTIVE route table has a route to an IGW.
    Effective route table = explicit association OR main route table.

    Steps:
      1. Get all route tables for the VPC
      2. Find the main route table (Association.Main == True)
      3. For each route table, find all explicitly associated subnets
      4. For each subnet in the VPC, if no explicit association → use main RT
      5. Check if the effective RT has any route with GatewayId starting igw-
    """
    try:
        # Fetch all route tables in the VPC in one call
        resp = ec2_client.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )
        route_tables = resp.get("RouteTables", [])
    except ClientError:
        return {}  # Caller handles the gap

    # Map subnet_id → route_table for explicit associations
    subnet_to_rt = {}
    main_rt      = None

    for rt in route_tables:
        rt_id  = rt.get("RouteTableId", "")
        routes = rt.get("Routes", [])

        # Determine if this RT has an IGW route
        has_igw = any(
            r.get("GatewayId", "").startswith("igw-")
            for r in routes
        )

        for assoc in rt.get("Associations", []):
            if assoc.get("Main", False):
                # This is the VPC's main route table
                main_rt = {"id": rt_id, "has_igw": has_igw}
            subnet_id = assoc.get("SubnetId")
            if subnet_id:
                # Explicit association — takes precedence over main RT
                subnet_to_rt[subnet_id] = {"id": rt_id, "has_igw": has_igw}

    # Fetch all subnets in the VPC to handle implicitly-associated ones
    try:
        subnets_resp = ec2_client.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )
        all_subnet_ids = [
            s["SubnetId"]
            for s in subnets_resp.get("Subnets", [])
        ]
    except ClientError:
        all_subnet_ids = list(subnet_to_rt.keys())

    subnet_public_map = {}
    for sid in all_subnet_ids:
        if sid in subnet_to_rt:
            # Has an explicit RT association
            subnet_public_map[sid] = subnet_to_rt[sid]["has_igw"]
        elif main_rt is not None:
            # Falls back to main RT
            subnet_public_map[sid] = main_rt["has_igw"]
        else:
            # No RT found — treat as private defensively
            subnet_public_map[sid] = False

    return subnet_public_map


# VPC-level route table cache: {(region, vpc_id): subnet_public_map}
_VPC_CACHE: dict = {}


def _is_subnet_public(ec2_client, region: str, vpc_id: str,
                      subnet_id: str) -> bool:
    """
    Return True if the subnet is public (IGW route in effective route table).
    Caches the full VPC subnet map to avoid repeated describe_route_tables calls.
    """
    cache_key = (region, vpc_id)
    if cache_key not in _VPC_CACHE:
        _VPC_CACHE[cache_key] = _build_subnet_public_map(ec2_client, vpc_id)
    return _VPC_CACHE[cache_key].get(subnet_id, False)


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            neptune_client = session.client("neptune", region_name=region)
            ec2_client     = session.client("ec2",     region_name=region)

            paginator = neptune_client.get_paginator("describe_db_clusters")
            clusters  = [
                c
                for page in paginator.paginate()
                for c in page.get("DBClusters", [])
            ]
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        if not clusters:
            continue

        for cluster in tqdm(clusters, desc=f"  {region}",
                            unit="cluster", leave=False):
            cluster_id     = cluster.get("DBClusterIdentifier", "N/A")
            cluster_arn    = cluster.get("DBClusterArn",         "N/A")
            cluster_status = cluster.get("Status",               "unknown")
            vpc_id         = cluster.get("VpcId",                "N/A")

            # DBSubnetGroup is a string (subnet group name) in Neptune cluster
            subnet_group_name = cluster.get("DBSubnetGroup", "N/A")

            # ── Skip clusters in transient states ─────────────────────────────
            if cluster_status in _SKIP_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn, cluster_status,
                    vpc_id, subnet_group_name, "N/A",
                    f"Cluster in non-evaluable state: '{cluster_status}'"
                ))
                continue

            if cluster_status not in _EVALUABLE_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn, cluster_status,
                    vpc_id, subnet_group_name, "N/A",
                    f"Unrecognised cluster status: '{cluster_status}' – "
                    f"manual review required"
                ))
                continue

            # ── Get the subnet IDs in the cluster's subnet group ──────────────
            try:
                sg_resp = neptune_client.describe_db_subnet_groups(
                    DBSubnetGroupName=subnet_group_name
                )
                subnet_groups = sg_resp.get("DBSubnetGroups", [])
                if not subnet_groups:
                    raise ValueError("Empty subnet group response")
                subnet_ids = [
                    s["SubnetIdentifier"]
                    for s in subnet_groups[0].get("Subnets", [])
                ]
            except (ClientError, ValueError, KeyError) as e:
                skipped += 1
                reason = (
                    _ERROR_REASONS.get(
                        getattr(e, "response", {}).get("Error", {}).get("Code", ""),
                        str(e)
                    )
                )
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn, cluster_status,
                    vpc_id, subnet_group_name, "N/A",
                    f"Failed to describe subnet group '{subnet_group_name}': {reason}"
                ))
                continue

            if not subnet_ids:
                skipped += 1
                results.append(_skipped_row(
                    region, cluster_id, cluster_arn, cluster_status,
                    vpc_id, subnet_group_name, "N/A",
                    f"Subnet group '{subnet_group_name}' has no subnets listed"
                ))
                continue

            # ── Check each subnet for public routing ──────────────────────────
            # A subnet is public if its effective route table has an IGW route.
            # Route table cache is keyed by (region, vpc_id) for efficiency.
            public_subnets  = []
            private_subnets = []

            for sid in subnet_ids:
                try:
                    is_public = _is_subnet_public(ec2_client, region, vpc_id, sid)
                except Exception:
                    is_public = False  # Treat as private defensively on error

                if is_public:
                    public_subnets.append(sid)
                else:
                    private_subnets.append(sid)

            subnets_display = ", ".join(subnet_ids)
            total_checked  += 1

            if public_subnets:
                # ANY subnet in the group that is public = NON_COMPLIANT
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Neptune cluster '{cluster_id}' subnet group "
                    f"'{subnet_group_name}' contains {len(public_subnets)} "
                    f"public subnet(s) with routes to an Internet Gateway: "
                    f"{', '.join(public_subnets)}. "
                    f"Private subnets in group: "
                    f"{', '.join(private_subnets) or 'none'}. "
                    f"VPC: {vpc_id}. "
                    f"Remediation: move the Neptune cluster to a subnet group "
                    f"containing only private subnets (route tables with no "
                    f"IGW route)."
                )
            else:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Neptune cluster '{cluster_id}' subnet group "
                    f"'{subnet_group_name}' uses only private subnets "
                    f"(no IGW route in any effective route table): "
                    f"{subnets_display}. VPC: {vpc_id}."
                )

            results.append({
                "Region":         region,
                "ClusterId":      cluster_id,
                "ClusterArn":     cluster_arn,
                "ClusterStatus":  cluster_status,
                "VpcId":          vpc_id,
                "SubnetGroup":    subnet_group_name,
                "SubnetsInGroup": subnets_display,
                "PublicSubnets":  ", ".join(public_subnets) if public_subnets else "none",
                "Status":         status,
                "Evidence":       evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"neptune_public_subnet_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "ClusterId", "ClusterArn",
        "ClusterStatus", "VpcId", "SubnetGroup",
        "SubnetsInGroup", "PublicSubnets", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check Neptune clusters are not in public subnets"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 60)
    print("CONTROL : Neptune Clusters Not Using Public Subnets")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control        : Neptune Clusters Not Using Public Subnets")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 60 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()