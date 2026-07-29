#!/usr/bin/env python3
"""
Control: AWS Backup Vault Is Encrypted At Rest
Checks every backup vault in every enabled region for the
"EncryptionKeyArn" field. Every AWS Backup vault is always encrypted with
a KMS key - there is no "unencrypted" backup vault option in the AWS API.
What differs is WHICH key is used:
  - Customer-managed KMS key (you control rotation, policy, deletion), or
  - The AWS-managed default key "aws/backup" (AWS controls it).
This control checks that an EncryptionKeyArn is present (always true for
a valid vault) and additionally flags whether it is the AWS-managed
default key, since many compliance frameworks specifically want a
customer-managed key rather than just "any" encryption.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Backup Vault Is Encrypted At Rest"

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
        "ResourceNotFoundException": "Vault not found (may have been deleted mid-scan)",
        "ServiceUnavailableException": "AWS Backup service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_vault(kms_key_arn):
    """
    Returns (status, evidence) based on the vault's EncryptionKeyArn.
    Compliant if any key is present. Notes (but does not fail) when the
    key is the AWS-managed default 'aws/backup' key, since that is a
    weaker posture than a customer-managed key for some frameworks.
    """
    if not kms_key_arn:
        return "NON_COMPLIANT", "No EncryptionKeyArn present - vault encryption state could not be confirmed"

    if "/aws/backup" in kms_key_arn or kms_key_arn.endswith("alias/aws/backup"):
        return "COMPLIANT", f"Encrypted with AWS-managed default key: {kms_key_arn} (NOTE: not a customer-managed key)"

    return "COMPLIANT", f"Encrypted with customer-managed KMS key: {kms_key_arn}"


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
                "Region": region, "VaultName": "N/A", "VaultArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # List backup vaults (paginated). The list response itself includes
        # EncryptionKeyArn per vault, so no extra describe call is needed.
        try:
            paginator = client.get_paginator("list_backup_vaults")
            for page in paginator.paginate():
                for vault in page.get("BackupVaultList", []):
                    total_checked += 1
                    vault_name = vault.get("BackupVaultName", "N/A")
                    vault_arn = vault.get("BackupVaultArn", "N/A")
                    kms_key_arn = vault.get("EncryptionKeyArn", "")

                    status, evidence = evaluate_vault(kms_key_arn)

                    if status == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1

                    results.append({
                        "Region": region, "VaultName": vault_name, "VaultArn": vault_arn,
                        "Status": status, "Evidence": evidence,
                    })
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "VaultName": "N/A", "VaultArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list backup vaults - {classify_error(e)}",
            })
            continue

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"backup_vault_encryption_{account_id}.csv"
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