#!/usr/bin/env python3
"""
Control : Network Firewall firewall is deployed across multiple Availability Zones
Script  : networkfirewall_multi_az.py
"""

import argparse
import csv
import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Network Firewall firewall is deployed across multiple Availability Zones"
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


def _skip(account_id, region, fw_name, fw_arn, reason):
    return {
        "Account":     account_id,
        "Region":      region,
        "ResourceId":  fw_name,
        "ResourceArn": fw_arn,
        "Status":      "SKIPPED",
        "Evidence":    reason,
    }


def _list_firewalls(client):
    """Paginate through all firewalls in a region."""
    paginator = client.get_paginator("list_firewalls")
    firewalls = []
    for page in paginator.paginate():
        firewalls.extend(page.get("Firewalls", []))
    return firewalls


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
            client = session.client("network-firewall", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A",
                                  f"Client init failed: {_err_code(e)}"))
            continue

        # ── List firewalls ──────────────────────────────────────────────────
        try:
            firewalls = _list_firewalls(client)
        except ClientError as e:
            code = _err_code(e)
            reason = (
                f"Access denied listing firewalls: {code}"
                if code in ("AccessDeniedException", "AccessDenied")
                else f"Error listing firewalls: {code}"
            )
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A", reason))
            continue

        if not firewalls:
            continue  # No firewalls in region — nothing to evaluate

        # ── Evaluate each firewall ──────────────────────────────────────────
        for fw in tqdm(firewalls, desc=f"  {region}", leave=False):
            fw_arn  = fw.get("FirewallArn", "N/A")
            fw_name = fw.get("FirewallName", "N/A")
            total_checked += 1

            try:
                resp   = client.describe_firewall(FirewallArn=fw_arn)
                fw_detail = resp.get("Firewall", {})

                # SubnetMappings holds one entry per AZ subnet
                subnet_mappings = fw_detail.get("SubnetMappings", [])
                az_count        = len(subnet_mappings)
                azs_deployed    = [s.get("SubnetId", "?") for s in subnet_mappings]

                if az_count >= 2:
                    status   = "COMPLIANT"
                    evidence = (
                        f"Firewall deployed across {az_count} subnet(s)/AZ(s): "
                        f"{', '.join(azs_deployed)}"
                    )
                    compliant += 1
                else:
                    status   = "NON_COMPLIANT"
                    evidence = (
                        f"Firewall deployed in only {az_count} subnet(s)/AZ(s): "
                        f"{', '.join(azs_deployed) if azs_deployed else 'none'}. "
                        f"At least 2 AZs required for multi-AZ compliance."
                    )
                    non_compliant += 1

            except ClientError as e:
                code = _err_code(e)
                skipped += 1
                total_checked -= 1  # Not successfully evaluated
                if code in ("AccessDeniedException", "AccessDenied"):
                    reason = f"Access denied reading firewall details: {code}"
                elif code == "ResourceNotFoundException":
                    reason = f"Firewall not found (may have been deleted): {code}"
                else:
                    reason = f"Error reading firewall details: {code}"
                results.append(_skip(account_id, region, fw_name, fw_arn, reason))
                continue

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  fw_name,
                "ResourceArn": fw_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"networkfirewall_multi_az_{account_id}.csv"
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