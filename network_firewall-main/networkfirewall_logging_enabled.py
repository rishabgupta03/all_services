#!/usr/bin/env python3
"""
Control : Network Firewall has logging enabled
Script  : networkfirewall_logging_enabled.py
"""

import argparse
import csv
import os
import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Network Firewall has logging enabled"
CSV_COLUMNS   = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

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
    """Extract error code from a ClientError."""
    return exc.response["Error"]["Code"]


def _skip(region, fw_id, arn, reason):
    return {
        "Region":      region,
        "ResourceId":  fw_id,
        "ResourceArn": arn,
        "Status":      "SKIPPED",
        "Evidence":    reason,
    }


def _list_firewalls(client, region):
    """Return list of {FirewallArn, FirewallName} dicts; raises on error."""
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
            results.append(_skip(region, "N/A", "N/A",
                                  f"Client init failed: {_err_code(e)}"))
            continue

        # ── List firewalls ──────────────────────────────────────────────────
        try:
            firewalls = _list_firewalls(client, region)
        except ClientError as e:
            code = _err_code(e)
            if code in ("AccessDeniedException", "AccessDenied"):
                reason = f"Access denied listing firewalls: {code}"
            else:
                reason = f"Error listing firewalls: {code}"
            skipped += 1
            results.append(_skip(region, "N/A", "N/A", reason))
            continue

        if not firewalls:
            continue  # No firewalls in this region — nothing to check

        # ── Evaluate each firewall ──────────────────────────────────────────
        for fw in tqdm(firewalls, desc=f"  {region}", leave=False):
            fw_arn  = fw.get("FirewallArn", "N/A")
            fw_name = fw.get("FirewallName", "N/A")
            total_checked += 1

            try:
                resp   = client.describe_logging_configuration(FirewallArn=fw_arn)
                log_cfg = resp.get("LoggingConfiguration", {})
                log_dests = log_cfg.get("LogDestinationConfigs", [])

                # Compliant if at least one log destination is configured
                if log_dests:
                    log_types = [ld.get("LogType", "UNKNOWN") for ld in log_dests]
                    status    = "COMPLIANT"
                    evidence  = f"Logging enabled with log types: {', '.join(log_types)}"
                    compliant += 1
                else:
                    status    = "NON_COMPLIANT"
                    evidence  = "No log destination configurations found; logging is not enabled"
                    non_compliant += 1

            except ClientError as e:
                code = _err_code(e)
                skipped += 1
                total_checked -= 1  # Not evaluated
                if code in ("AccessDeniedException", "AccessDenied"):
                    reason = f"Access denied reading logging config: {code}"
                elif code == "ResourceNotFoundException":
                    reason = f"Firewall not found (may have been deleted): {code}"
                else:
                    reason = f"Error reading logging config: {code}"
                results.append(_skip(region, fw_name, fw_arn, reason))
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
    filename = f"networkfirewall_logging_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in results:
            row.setdefault("Account", account_id)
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