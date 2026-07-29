#!/usr/bin/env python3
"""
Control: At Least One AWS Backup Vault Exists
This is an ACCOUNT-LEVEL existence control, same pattern as the
"at least one AWS Backup plan exists" / "report plan exists" controls:
the question is "does this account have at least one backup vault
anywhere?" - not whether each vault is configured a certain way.

IMPORTANT NOTE FOR REVIEWER:
AWS automatically creates a vault literally named "Default" the first
time AWS Backup is used in a region (e.g. the first backup job, or even
just visiting the console). That means this control can trivially read
as COMPLIANT just because the "Default" vault exists, even if no real
backup strategy has been set up. This script flags that distinction in
the evidence column (whether a found vault is the auto-created Default
vault or a custom one) so a reviewer isn't misled into thinking
"COMPLIANT" automatically means "an actual backup vault was deliberately
configured." If your team wants this control to require at least one
NON-default vault, that is a one-line change noted in evaluate below.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "At Least One AWS Backup Vault Exists"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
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
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidParameterValueException": "Invalid parameter supplied",
        "ServiceUnavailableException": "AWS Backup service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0
    vaults_found = []  # (region, name, arn)

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("backup", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "VaultName": "N/A", "VaultArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # List backup vaults in this region (paginated)
        try:
            paginator = client.get_paginator("list_backup_vaults")
            for page in paginator.paginate():
                for vault in page.get("BackupVaultList", []):
                    vaults_found.append((
                        region,
                        vault.get("BackupVaultName", "N/A"),
                        vault.get("BackupVaultArn", "N/A"),
                    ))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "VaultName": "N/A", "VaultArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list backup vaults - {classify_error(e)}",
            })
            continue

    # ---- Account-level rollup ----
    if vaults_found:
        for region, name, arn in vaults_found:
            total_checked += 1
            compliant += 1
            is_default = name.lower() == "default"
            note = " (NOTE: this is the AWS auto-created Default vault, not a custom one)" if is_default else ""
            results.append({
                "Region": region, "VaultName": name, "VaultArn": arn,
                "Status": "COMPLIANT",
                "Evidence": f"Backup vault exists in this region - satisfies account-level control{note}",
            })
    else:
        total_checked += 1
        non_compliant += 1
        results.append({
            "Region": "ALL_REGIONS", "VaultName": "N/A", "VaultArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": "No AWS Backup vault found in any enabled region for this account",
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"backup_vault_exists_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "VaultName", "VaultArn", "Status", "Evidence"]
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
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()