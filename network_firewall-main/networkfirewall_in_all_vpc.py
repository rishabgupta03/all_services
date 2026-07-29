#!/usr/bin/env python3
"""
Control : VPC has Network Firewall enabled
Script  : networkfirewall_in_all_vpc.py

Approach:
  - List all non-default VPCs in each region
  - List all Network Firewalls in the same region
  - A VPC is COMPLIANT if at least one firewall's SubnetMappings
    belong to subnets inside that VPC
  - A VPC with no associated firewall is NON_COMPLIANT
"""

import argparse
import csv
import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "VPC has Network Firewall enabled"
CSV_COLUMNS  = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id     = creds["AccessKeyId"],
            aws_secret_access_key = creds["SecretAccessKey"],
            aws_session_token     = creds["SessionToken"],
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

def _err_code(exc):
    """Extract error code string from a ClientError."""
    return exc.response["Error"]["Code"]


def _skip(account_id, region, vpc_id, vpc_arn, reason):
    return {
        "Account":     account_id,
        "Region":      region,
        "ResourceId":  vpc_id,
        "ResourceArn": vpc_arn,
        "Status":      "SKIPPED",
        "Evidence":    reason,
    }


def _list_vpcs(ec2_client):
    """Return all non-default VPCs via paginator."""
    paginator = ec2_client.get_paginator("describe_vpcs")
    vpcs = []
    for page in paginator.paginate(Filters=[{"Name": "isDefault", "Values": ["false"]}]):
        vpcs.extend(page.get("Vpcs", []))
    return vpcs


def _list_firewalls_detail(nfw_client):
    """
    Return list of describe_firewall results for all firewalls in the region.
    Each entry is the full Firewall dict (contains VpcId and SubnetMappings).
    """
    paginator = nfw_client.get_paginator("list_firewalls")
    arns = []
    for page in paginator.paginate():
        arns.extend([fw.get("FirewallArn") for fw in page.get("Firewalls", [])])

    details = []
    for arn in arns:
        try:
            resp = nfw_client.describe_firewall(FirewallArn=arn)
            details.append(resp.get("Firewall", {}))
        except ClientError:
            pass  # Individual firewall describe failures are non-fatal here
    return details


def _build_protected_vpcs(firewall_details):
    """
    Return a dict: {vpc_id: [firewall_name, ...]} for VPCs that have
    at least one Network Firewall deployed inside them.
    """
    protected = {}
    for fw in firewall_details:
        vpc_id  = fw.get("VpcId")
        fw_name = fw.get("FirewallName", "unknown")
        if vpc_id:
            protected.setdefault(vpc_id, []).append(fw_name)
    return protected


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

    print(f"\nRegions to Scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ec2_client = session.client("ec2", region_name=region)
            nfw_client = session.client("network-firewall", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A",
                                  f"Client init failed: {_err_code(e)}"))
            continue

        # ── List VPCs ───────────────────────────────────────────────────────
        try:
            vpcs = _list_vpcs(ec2_client)
        except ClientError as e:
            code = _err_code(e)
            reason = (
                f"Access denied listing VPCs: {code}"
                if code in ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation")
                else f"Error listing VPCs: {code}"
            )
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A", reason))
            continue

        if not vpcs:
            continue  # No non-default VPCs in this region

        # ── Build map of VPCs protected by a firewall ───────────────────────
        try:
            firewall_details = _list_firewalls_detail(nfw_client)
            protected_vpcs   = _build_protected_vpcs(firewall_details)
        except ClientError as e:
            code = _err_code(e)
            # Cannot determine firewall coverage — mark all VPCs in region skipped
            reason = (
                f"Access denied listing firewalls: {code}"
                if code in ("AccessDeniedException", "AccessDenied")
                else f"Error listing firewalls: {code}"
            )
            for vpc in vpcs:
                vpc_id = vpc.get("VpcId", "N/A")
                vpc_arn = f"arn:aws:ec2:{region}:{account_id}:vpc/{vpc_id}"
                skipped += 1
                results.append(_skip(account_id, region, vpc_id, vpc_arn, reason))
            continue

        # ── Evaluate each VPC ───────────────────────────────────────────────
        for vpc in tqdm(vpcs, desc=f"  {region}", leave=False):
            vpc_id  = vpc.get("VpcId", "N/A")
            vpc_arn = f"arn:aws:ec2:{region}:{account_id}:vpc/{vpc_id}"
            total_checked += 1

            if vpc_id in protected_vpcs:
                fw_names = ", ".join(protected_vpcs[vpc_id])
                status   = "COMPLIANT"
                evidence = (
                    f"VPC is protected by Network Firewall(s): {fw_names}"
                )
                compliant += 1
            else:
                status   = "NON_COMPLIANT"
                evidence = (
                    "No Network Firewall is deployed in this VPC. "
                    "Traffic is not being inspected by AWS Network Firewall."
                )
                non_compliant += 1

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  vpc_id,
                "ResourceArn": vpc_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"networkfirewall_in_all_vpc_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in results:
            writer.writerow({col: row.get(col, "N/A") for col in CSV_COLUMNS})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 54)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 54)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 54)
    print(f"  CONTROL       : {CONTROL_NAME}")
    print(f"  ACCOUNT       : {account_id}")
    print(f"  TOTAL CHECKED : {total_checked}")
    print(f"  COMPLIANT     : {compliant}")
    print(f"  NON-COMPLIANT : {non_compliant}")
    print(f"  SKIPPED       : {skipped}")
    print(f"  OVERALL       : {overall}")
    print(f"  CSV GENERATED : {csv_file}")
    print("=" * 54 + "\n")


if __name__ == "__main__":
    main()