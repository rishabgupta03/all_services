#!/usr/bin/env python3
"""
Control: AWS Backup Recovery Point Is Encrypted At Rest
Checks every recovery point in every backup vault, in every enabled
region, for the "IsEncrypted" flag returned by AWS Backup. This flag
reflects whether the underlying recovery point data is encrypted at rest
(backed by a KMS key, either customer-managed or the resource's own
encryption, depending on resource type).
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Backup Recovery Point Is Encrypted At Rest"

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
        "ResourceNotFoundException": "Vault or recovery point not found (may have been deleted mid-scan)",
        "ServiceUnavailableException": "AWS Backup service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_recovery_point(rp):
    """
    Returns (status, evidence) based on the recovery point's IsEncrypted
    flag and (when available) its KMS key ARN.
    """
    is_encrypted = rp.get("IsEncrypted")
    status_code = rp.get("Status", "UNKNOWN")

    if status_code not in ("COMPLETED", "PARTIAL", "EXPIRED"):
        # Recovery point still creating/deleting - encryption flag may not
        # be final yet. Treat as skipped rather than guessing.
        return "SKIPPED", f"Recovery point status is '{status_code}' - encryption state not final, skipping evaluation"

    if is_encrypted is True:
        kms_key = rp.get("EncryptionKeyArn", "")
        key_note = f" (KMS key: {kms_key})" if kms_key else ""
        return "COMPLIANT", f"Recovery point is encrypted at rest{key_note}"

    if is_encrypted is False:
        return "NON_COMPLIANT", "Recovery point is NOT encrypted at rest (IsEncrypted=False)"

    return "SKIPPED", "IsEncrypted field not present in API response - could not determine encryption state"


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

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("backup", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "VaultName": "N/A", "RecoveryPointArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List backup vaults (paginated)
        try:
            vaults = []
            paginator = client.get_paginator("list_backup_vaults")
            for page in paginator.paginate():
                vaults.extend(page.get("BackupVaultList", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "VaultName": "N/A", "RecoveryPointArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list backup vaults - {classify_error(e)}",
            })
            continue

        if not vaults:
            continue

        for vault in vaults:
            vault_name = vault.get("BackupVaultName")

            # 2. List recovery points in this vault (paginated)
            try:
                rp_paginator = client.get_paginator("list_recovery_points_by_backup_vault")
                for page in rp_paginator.paginate(BackupVaultName=vault_name):
                    for rp in page.get("RecoveryPoints", []):
                        total_checked += 1
                        rp_arn = rp.get("RecoveryPointArn", "N/A")

                        status, evidence = evaluate_recovery_point(rp)

                        if status == "COMPLIANT":
                            compliant += 1
                        elif status == "NON_COMPLIANT":
                            non_compliant += 1
                        else:
                            skipped += 1

                        results.append({
                            "Region": region, "VaultName": vault_name, "RecoveryPointArn": rp_arn,
                            "Status": status, "Evidence": evidence,
                        })
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "VaultName": vault_name, "RecoveryPointArn": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": f"Could not list recovery points - {classify_error(e)}",
                })
                continue

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"backup_recovery_point_encryption_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "VaultName", "RecoveryPointArn", "Status", "Evidence"]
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