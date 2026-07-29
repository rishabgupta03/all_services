#!/usr/bin/env python3
"""
Control     : VPCs are present in more than one region
Description : Scans all enabled regions for non-default VPCs and checks
              whether custom VPCs exist in more than one region.

              Default VPCs (isDefault=True) are intentionally excluded -
              AWS creates a default VPC in every region automatically so
              including them would make this control always pass and
              meaningless as an architecture check.

              Evaluation (account-level):
              - Non-default VPCs found in > 1 region → COMPLIANT
              - Non-default VPCs found in exactly 1 region → NON_COMPLIANT
                (single-region deployment, no multi-region presence)
              - No non-default VPCs found in any region → NON_COMPLIANT

              CSV output:
              - One row per region summarising VPCs found (informational)
              - One account-level COMPLIANT / NON_COMPLIANT row

              This two-row-type structure gives the auditor both the
              per-region detail and the overall compliance verdict in
              one file. The regional rows use Status "INFO" to distinguish
              them from the account-level finding.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "VPCs Are Present In More Than One Region"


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
    """All opted-in regions enabled for this account."""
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


def list_non_default_vpcs(ec2_client):
    """
    Returns all non-default VPCs in this region using the isDefault
    filter at the API level to avoid pulling default VPCs into memory.
    """
    vpcs      = []
    paginator = ec2_client.get_paginator("describe_vpcs")
    for page in paginator.paginate(
        Filters=[{"Name": "isDefault", "Values": ["false"]}]
    ):
        vpcs.extend(page.get("Vpcs", []))
    return vpcs


def get_vpc_name(vpc):
    """Extracts the Name tag value or returns the VPC ID as fallback."""
    for tag in vpc.get("Tags") or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return vpc.get("VpcId", "unknown")


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id     = get_account_id(session)
    regions        = get_regions(session)
    results        = []
    skipped        = 0

    # Per-region VPC data collected before determining account-level status
    regions_with_vpcs   = {}   # region -> list of (vpc_id, name, cidr)
    regions_no_vpcs     = []
    regions_skipped     = []

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ec2  = session.client("ec2", region_name=region)
            vpcs = list_non_default_vpcs(ec2)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            regions_skipped.append(region)
            results.append({
                "Region":      region,
                "ResourceId":  "N/A",
                "ResourceArn": "N/A",
                "Status":      "SKIPPED",
                "Evidence":    explain_error(e, "ec2:DescribeVpcs"),
            })
            continue

        if vpcs:
            vpc_summaries = [
                f"{v.get('VpcId')} ({get_vpc_name(v)}, "
                f"CIDR: {v.get('CidrBlock', 'unknown')})"
                for v in vpcs
            ]
            regions_with_vpcs[region] = vpc_summaries
            # Cap display at 5 VPCs per region in evidence
            shown   = vpc_summaries[:5]
            extra   = len(vpc_summaries) - 5
            display = ", ".join(shown)
            if extra > 0:
                display += f" (and {extra} more)"
            results.append({
                "Region":      region,
                "ResourceId":  f"{len(vpcs)} VPC(s)",
                "ResourceArn": f"arn:aws:ec2:{region}:{account_id}:vpc/",
                "Status":      "INFO",
                "Evidence":    (
                    f"{len(vpcs)} non-default VPC(s) found: {display}"
                ),
            })
        else:
            regions_no_vpcs.append(region)
            results.append({
                "Region":      region,
                "ResourceId":  "0 VPCs",
                "ResourceArn": f"arn:aws:ec2:{region}:{account_id}:vpc/",
                "Status":      "INFO",
                "Evidence":    "No non-default VPCs in this region",
            })

    # Account-level compliance determination
    num_regions_with_vpcs = len(regions_with_vpcs)
    total_vpcs = sum(len(v) for v in regions_with_vpcs.values())

    if num_regions_with_vpcs > 1:
        overall_status = "COMPLIANT"
        region_list    = ", ".join(
            f"{r} ({len(v)} VPC(s))"
            for r, v in sorted(regions_with_vpcs.items())
        )
        account_evidence = (
            f"Non-default VPCs found in {num_regions_with_vpcs} regions "
            f"({total_vpcs} VPC(s) total): {region_list}"
        )
        total_checked = 1
        compliant     = 1
        non_compliant = 0
    elif num_regions_with_vpcs == 1:
        overall_status   = "NON_COMPLIANT"
        only_region      = list(regions_with_vpcs.keys())[0]
        account_evidence = (
            f"Non-default VPCs exist in only 1 region ('{only_region}') - "
            f"no multi-region VPC presence detected. "
            f"{len(regions_no_vpcs)} region(s) have no custom VPCs"
            + (
                f". {len(regions_skipped)} region(s) could not be scanned"
                if regions_skipped else ""
            )
        )
        total_checked = 1
        compliant     = 0
        non_compliant = 1
    else:
        overall_status   = "NON_COMPLIANT"
        account_evidence = (
            "No non-default VPCs found in any region - "
            "no custom VPC infrastructure detected across the account"
            + (
                f". Note: {len(regions_skipped)} region(s) could not be "
                f"scanned ({', '.join(regions_skipped)})"
                if regions_skipped else ""
            )
        )
        total_checked = 1
        compliant     = 0
        non_compliant = 1

    # Append account-level summary row last so it's easy to find
    results.append({
        "Region":      "account-level",
        "ResourceId":  f"account/{account_id}",
        "ResourceArn": f"arn:aws:iam::{account_id}:root",
        "Status":      overall_status,
        "Evidence":    account_evidence,
    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"vpcs_present_in_multiple_regions_{account_id}.csv"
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

    # Derive overall from the account-level row
    account_row = next(
        (r for r in results if r["Region"] == "account-level"), {}
    )
    overall = account_row.get("Status", "INCONCLUSIVE")
    if skipped > 0 and total_checked == 0:
        overall = "INCONCLUSIVE - all regions skipped, see CSV Evidence column"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (account-level evaluation)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}  (regions that could not be scanned)")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()