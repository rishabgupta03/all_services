#!/usr/bin/env python3
"""
Control : VPC peering connection route tables do not include 0.0.0.0/0
          or entire requestor/acceptor VPC CIDR routes

Logic   :
  For every active VPC peering connection in every enabled region,
  inspect all route tables that contain routes pointing to that
  peering connection. Flag any route whose destination is:
    1. "0.0.0.0/0"  → all IPv4 traffic routed through peering
    2. "::/0"       → all IPv6 traffic routed through peering
    3. Entire CIDR of the requestor VPC (e.g. 10.0.0.0/16 when VPC is /16)
    4. Entire CIDR of the acceptor VPC  (e.g. 172.16.0.0/16 when VPC is /16)

  Routes with more specific CIDRs (e.g. 10.0.1.0/24 from a /16 VPC)
  are COMPLIANT — they follow least-privilege access.

  COMPLIANT     → All peering routes are more specific than VPC CIDRs
                  (no wildcards, no full VPC CIDR blocks)
  NON_COMPLIANT → Any peering route has 0.0.0.0/0, ::/0,
                  or entire requestor/acceptor VPC CIDR
  SKIPPED       → Access denied or API error

  Resource = peering connection (one row per PCX per region)

  API flow (three-step):
    Step 1: describe_vpc_peering_connections
            → PeeringConnectionId, RequesterVpcInfo.CidrBlock,
              AccepterVpcInfo.CidrBlock, Status
    Step 2: describe_route_tables filtered by
            route.vpc-peering-connection-id = pcx-id
            → all route tables with routes for this PCX
    Step 3: For each route in each table where
            VpcPeeringConnectionId matches → check DestinationCidrBlock
            and DestinationIpv6CidrBlock

  PCX ARN: arn:aws:ec2:{region}:{account}:vpc-peering-connection/{pcx-id}
"""

import argparse
import csv
import ipaddress
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = (
    "VPC peering connection route tables do not include "
    "0.0.0.0/0 or entire requestor/acceptor VPC CIDR routes"
)

# Peering connection states to skip
SKIP_STATES = {
    "deleted", "deleting", "expired", "failed",
    "rejected", "pending-acceptance",
}

# Wildcard routes always NON_COMPLIANT
WILDCARD_ROUTES = {"0.0.0.0/0", "::/0"}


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
def list_active_peering_connections(client):
    """
    Paginate describe_vpc_peering_connections for active connections.
    Returns list of peering connection dicts.
    """
    connections = []
    paginator   = client.get_paginator(
        "describe_vpc_peering_connections")
    for page in paginator.paginate(
        Filters=[{
            "Name":   "status-code",
            "Values": ["active"],
        }]
    ):
        connections.extend(page.get("VpcPeeringConnections", []))
    return connections


def get_route_tables_for_pcx(client, pcx_id):
    """
    Get all route tables that have a route pointing to this PCX.
    Uses filter route.vpc-peering-connection-id.
    """
    tables    = []
    paginator = client.get_paginator("describe_route_tables")
    for page in paginator.paginate(
        Filters=[{
            "Name":   "route.vpc-peering-connection-id",
            "Values": [pcx_id],
        }]
    ):
        tables.extend(page.get("RouteTables", []))
    return tables


def get_all_vpc_cidrs(pcx):
    """
    Collect all CIDRs of requestor and acceptor VPCs.
    Includes primary CIDR and any CidrBlockSet entries.
    Returns (requestor_cidrs, acceptor_cidrs).
    """
    def extract_cidrs(vpc_info):
        cidrs = set()
        primary = vpc_info.get("CidrBlock")
        if primary:
            cidrs.add(primary)
        for entry in vpc_info.get("CidrBlockSet", []):
            c = entry.get("CidrBlock")
            if c:
                cidrs.add(c)
        for entry in vpc_info.get("Ipv6CidrBlockSet", []):
            c = entry.get("Ipv6CidrBlock")
            if c:
                cidrs.add(c)
        return cidrs

    req_cidrs = extract_cidrs(pcx.get("RequesterVpcInfo", {}))
    acc_cidrs = extract_cidrs(pcx.get("AccepterVpcInfo", {}))
    return req_cidrs, acc_cidrs


def is_overly_permissive(destination, requester_cidrs, accepter_cidrs):
    """
    Returns (is_bad, reason) for a given route destination.

    Bad if:
      1. destination is 0.0.0.0/0 or ::/0
      2. destination exactly matches a requestor VPC CIDR
      3. destination exactly matches an acceptor VPC CIDR
    """
    # Check wildcards first
    if destination in WILDCARD_ROUTES:
        return True, f"wildcard route {destination}"

    # Try to parse as network
    try:
        dest_net = ipaddress.ip_network(destination, strict=False)
    except ValueError:
        return False, ""

    # Check if destination exactly equals any requestor VPC CIDR
    for cidr in requester_cidrs:
        try:
            req_net = ipaddress.ip_network(cidr, strict=False)
            if dest_net == req_net:
                return True, (
                    f"{destination} equals entire requestor "
                    f"VPC CIDR {cidr}"
                )
        except ValueError:
            continue

    # Check if destination exactly equals any acceptor VPC CIDR
    for cidr in accepter_cidrs:
        try:
            acc_net = ipaddress.ip_network(cidr, strict=False)
            if dest_net == acc_net:
                return True, (
                    f"{destination} equals entire acceptor "
                    f"VPC CIDR {cidr}"
                )
        except ValueError:
            continue

    return False, ""


def analyze_routes_for_pcx(route_tables, pcx_id,
                            requester_cidrs, accepter_cidrs):
    """
    Scan all routes in all route tables pointing to pcx_id.
    Returns (violations, compliant_routes).
    Each violation: {route_table_id, destination, reason}
    """
    violations      = []
    compliant_routes = []

    for rt in route_tables:
        rt_id  = rt.get("RouteTableId", "N/A")
        routes = rt.get("Routes", [])

        for route in routes:
            # Only check routes that use this peering connection
            if route.get("VpcPeeringConnectionId") != pcx_id:
                continue

            # Check IPv4 destination
            dest_v4 = route.get("DestinationCidrBlock", "")
            if dest_v4:
                bad, reason = is_overly_permissive(
                    dest_v4, requester_cidrs, accepter_cidrs)
                if bad:
                    violations.append({
                        "RouteTableId": rt_id,
                        "Destination":  dest_v4,
                        "Reason":       reason,
                    })
                else:
                    compliant_routes.append(
                        f"{rt_id}→{dest_v4}")

            # Check IPv6 destination
            dest_v6 = route.get("DestinationIpv6CidrBlock", "")
            if dest_v6:
                bad, reason = is_overly_permissive(
                    dest_v6, requester_cidrs, accepter_cidrs)
                if bad:
                    violations.append({
                        "RouteTableId": rt_id,
                        "Destination":  dest_v6,
                        "Reason":       reason,
                    })
                else:
                    compliant_routes.append(
                        f"{rt_id}→{dest_v6}")

    return violations, compliant_routes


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
            client = session.client("ec2", region_name=region)
            pcx_list = list_active_peering_connections(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not pcx_list:
            continue

        for pcx in tqdm(pcx_list, desc=f"  {region}", leave=False):
            pcx_id     = pcx.get("VpcPeeringConnectionId", "N/A")
            pcx_state  = pcx.get("Status", {}).get("Code", "N/A")
            req_vpc    = pcx.get("RequesterVpcInfo", {}).get(
                "VpcId", "N/A")
            acc_vpc    = pcx.get("AccepterVpcInfo", {}).get(
                "VpcId", "N/A")
            pcx_arn    = (
                f"arn:aws:ec2:{region}:{account_id}"
                f":vpc-peering-connection/{pcx_id}"
            )

            requester_cidrs, accepter_cidrs = get_all_vpc_cidrs(pcx)
            req_cidr_str = ", ".join(requester_cidrs) or "N/A"
            acc_cidr_str = ", ".join(accepter_cidrs) or "N/A"

            # Get route tables referencing this PCX
            try:
                route_tables = get_route_tables_for_pcx(client, pcx_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, pcx_id, pcx_arn,
                    f"{req_vpc}↔{acc_vpc}",
                    req_cidr_str, acc_cidr_str, "N/A",
                    "SKIPPED",
                    f"describe_route_tables failed: {code}",
                ))
                continue

            violations, compliant_routes = analyze_routes_for_pcx(
                route_tables, pcx_id,
                requester_cidrs, accepter_cidrs,
            )

            total_checked += 1

            if not violations:
                compliant += 1
                status   = "COMPLIANT"
                if not route_tables:
                    evidence = (
                        f"Peering connection '{pcx_id}' "
                        f"({req_vpc} ↔ {acc_vpc}) has no route table "
                        "entries — no overly permissive routes exist."
                    )
                else:
                    evidence = (
                        f"Peering connection '{pcx_id}' "
                        f"({req_vpc} ↔ {acc_vpc}) has no overly "
                        f"permissive routes. {len(compliant_routes)} "
                        "compliant route(s) found with specific CIDRs: "
                        f"{'; '.join(compliant_routes[:5])}"
                        f"{'...' if len(compliant_routes) > 5 else ''}."
                    )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                viol_str = "; ".join(
                    f"RT={v['RouteTableId']} dest={v['Destination']} "
                    f"({v['Reason']})"
                    for v in violations
                )
                evidence = (
                    f"Peering connection '{pcx_id}' "
                    f"({req_vpc} ↔ {acc_vpc}) has "
                    f"{len(violations)} overly permissive route(s): "
                    f"{viol_str}. "
                    "Replace broad CIDR routes with specific subnet "
                    "CIDRs to follow least-privilege access."
                )

            results.append(_row(
                account_id, region, pcx_id, pcx_arn,
                f"{req_vpc}↔{acc_vpc}",
                req_cidr_str, acc_cidr_str,
                str(len(violations)),
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, pcx_id, pcx_arn,
         vpc_pair, req_cidr, acc_cidr,
         violation_count, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "PeeringConnectionId": pcx_id,
        "ResourceArn":      pcx_arn,
        "VpcPair":          vpc_pair,
        "RequesterVpcCidr": req_cidr,
        "AccepterVpcCidr":  acc_cidr,
        "ViolationCount":   violation_count,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"vpc_peering_route_least_access_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "PeeringConnectionId", "ResourceArn",
        "VpcPair", "RequesterVpcCidr", "AccepterVpcCidr",
        "ViolationCount", "Status", "Evidence",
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
        description=(
            "Check: VPC peering routes do not include 0.0.0.0/0 "
            "or entire VPC CIDR blocks"
        )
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