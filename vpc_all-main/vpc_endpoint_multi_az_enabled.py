#!/usr/bin/env python3
"""
Control : Amazon VPC interface endpoint has subnets in multiple
          availability zones

Logic   :
  For every VPC Interface endpoint in every enabled region,
  check that the SubnetIds span at least 2 distinct Availability Zones.

  >= 2 distinct AZs across SubnetIds → COMPLIANT   ✅
  1 AZ or 0 subnets                  → NON_COMPLIANT ❌
  Access denied / API error          → SKIPPED

  Why this matters:
    A VPC Interface Endpoint (PrivateLink) creates ENIs in each
    specified subnet. If all subnets are in one AZ and that AZ fails,
    the endpoint becomes unreachable. Multi-AZ deployment ensures
    the endpoint remains available during an AZ outage.

  Scope: Interface endpoints ONLY.
    - Gateway endpoints (S3, DynamoDB) do not use subnets — SKIPPED
    - GatewayLoadBalancer endpoints use subnets differently — SKIPPED

  States skipped: deleting, deleted, expired, rejected, failed

  API flow (two-step):
    Step 1: describe_vpc_endpoints (filtered to Interface type)
            → SubnetIds per endpoint
    Step 2: describe_subnets(SubnetIds)
            → AvailabilityZone per subnet
    Count distinct AZs → evaluate compliance

  Endpoint ARN: arn:aws:ec2:{region}:{account}:vpc-endpoint/{id}
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = ("Amazon VPC interface endpoint has subnets "
                "in multiple availability zones")

# States where endpoint is active and should be checked
ACTIVE_STATES    = {"available", "pending", "partial"}
# States to skip
SKIP_STATES      = {"deleting", "deleted", "expired",
                    "rejected", "failed"}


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
def list_interface_endpoints(client):
    """
    Paginate describe_vpc_endpoints filtered to Interface type.
    Returns list of endpoint dicts.
    """
    endpoints = []
    paginator = client.get_paginator("describe_vpc_endpoints")
    for page in paginator.paginate(
        Filters=[{
            "Name":   "vpc-endpoint-type",
            "Values": ["Interface"],
        }]
    ):
        endpoints.extend(page.get("VpcEndpoints", []))
    return endpoints


def get_subnet_az_map(client, subnet_ids):
    """
    Given a list of subnet IDs, return {subnet_id: availability_zone}.
    Uses describe_subnets — no paginator needed for small subnet lists.
    """
    if not subnet_ids:
        return {}
    try:
        resp = client.describe_subnets(SubnetIds=list(subnet_ids))
        return {
            s["SubnetId"]: s["AvailabilityZone"]
            for s in resp.get("Subnets", [])
        }
    except ClientError:
        return {}


def get_endpoint_name(tags):
    """Extract Name tag value from tags list."""
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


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
            client    = session.client("ec2", region_name=region)
            endpoints = list_interface_endpoints(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A",
                "0", "0", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not endpoints:
            continue

        for ep in tqdm(endpoints, desc=f"  {region}", leave=False):
            ep_id      = ep.get("VpcEndpointId", "N/A")
            ep_state   = ep.get("State", "N/A")
            ep_service = ep.get("ServiceName", "N/A")
            ep_vpc     = ep.get("VpcId", "N/A")
            ep_name    = get_endpoint_name(ep.get("Tags", []))
            ep_arn     = (
                f"arn:aws:ec2:{region}:{account_id}"
                f":vpc-endpoint/{ep_id}"
            )
            subnet_ids = ep.get("SubnetIds", [])

            # Skip inactive endpoints
            if ep_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, ep_id, ep_arn,
                    ep_name, ep_vpc, ep_service,
                    "0", "0", "SKIPPED",
                    f"Endpoint is in '{ep_state}' state — skipping.",
                ))
                continue

            # No subnets configured at all
            if not subnet_ids:
                non_compliant += 1
                total_checked += 1
                results.append(_row(
                    account_id, region, ep_id, ep_arn,
                    ep_name, ep_vpc, ep_service,
                    "0", "0", "NON_COMPLIANT",
                    f"Interface endpoint '{ep_id}' (service: {ep_service}, "
                    f"vpc: {ep_vpc}) has NO subnets configured. "
                    "Add subnets from at least 2 different Availability "
                    "Zones to ensure high availability.",
                ))
                continue

            # Get AZ per subnet
            subnet_az_map = get_subnet_az_map(client, subnet_ids)
            az_set        = set(subnet_az_map.values())
            num_subnets   = len(subnet_ids)
            num_azs       = len(az_set)
            az_list       = ", ".join(sorted(az_set)) if az_set else "unknown"

            total_checked += 1

            if num_azs >= 2:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Interface endpoint '{ep_id}' "
                    f"(service: {ep_service}, vpc: {ep_vpc}) "
                    f"has {num_subnets} subnet(s) across {num_azs} "
                    f"Availability Zone(s): {az_list}. "
                    "Endpoint remains available if one AZ fails."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Interface endpoint '{ep_id}' "
                    f"(service: {ep_service}, vpc: {ep_vpc}) "
                    f"has {num_subnets} subnet(s) in only {num_azs} "
                    f"Availability Zone(s): {az_list}. "
                    "Add subnets from at least one additional AZ to "
                    "ensure the endpoint remains available during "
                    "an AZ failure."
                )

            results.append(_row(
                account_id, region, ep_id, ep_arn,
                ep_name, ep_vpc, ep_service,
                str(num_subnets), str(num_azs),
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, ep_id, ep_arn,
         ep_name, vpc_id, service_name,
         num_subnets, num_azs, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "EndpointId":       ep_id,
        "ResourceArn":      ep_arn,
        "EndpointName":     ep_name,
        "VpcId":            vpc_id,
        "ServiceName":      service_name,
        "SubnetCount":      num_subnets,
        "AZCount":          num_azs,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"vpc_interface_endpoint_multi_az_subnets_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "EndpointId", "ResourceArn",
        "EndpointName", "VpcId", "ServiceName",
        "SubnetCount", "AZCount", "Status", "Evidence",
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
            "Check: VPC interface endpoint has subnets "
            "in multiple AZs"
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