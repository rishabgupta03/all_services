#!/usr/bin/env python3
"""
Control: SageMaker notebook instance is encrypted with a KMS key.

Checks every SageMaker notebook instance in every enabled region and
verifies that a KmsKeyId is configured for its attached ML storage volume.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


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
            sm = session.client("sagemaker", region_name=region)
            paginator = sm.get_paginator("list_notebook_instances")
            notebooks = []
            for page in paginator.paginate():
                notebooks.extend(page.get("NotebookInstances", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "NotebookInstanceName": "N/A",
                "NotebookInstanceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for nb in notebooks:
            total_checked += 1
            nb_name = nb.get("NotebookInstanceName", "N/A")
            nb_arn = nb.get("NotebookInstanceArn", "N/A")

            try:
                detail = sm.describe_notebook_instance(NotebookInstanceName=nb_name)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "NotebookInstanceName": nb_name,
                    "NotebookInstanceArn": nb_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            kms_key_id = detail.get("KmsKeyId")

            if kms_key_id:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Encrypted with KMS key: {kms_key_id}"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "No KMS key configured for the notebook instance's storage volume"

            results.append({
                "Region": region,
                "NotebookInstanceName": nb_name,
                "NotebookInstanceArn": nb_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"sagemaker_notebook_kms_encryption_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "NotebookInstanceName", "NotebookInstanceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "NotebookInstanceName": row["NotebookInstanceName"],
                "NotebookInstanceArn": row["NotebookInstanceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check SageMaker notebook instances are encrypted with a KMS key."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "SageMaker - Notebook Instance Encrypted With KMS Key"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()