#!/usr/bin/env python3
"""
Control: MSK Connect connector has encryption in transit enabled.

Checks every MSK Connect connector in every enabled region and verifies that
kafkaClusterEncryptionInTransit.encryptionType is set to "TLS" (not
"PLAINTEXT"). This is a setting on the connector itself, controlling how it
talks to the Kafka cluster's bootstrap brokers - separate from the
encryption settings on the MSK cluster.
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


REQUIRED_ENCRYPTION_TYPE = "TLS"


def get_encryption_type(kafkaconnect, connector_arn, connector_summary):
    """
    Returns the kafkaClusterEncryptionInTransit.encryptionType value.
    Falls back to a describe_connector call if not present on the summary
    returned by list_connectors.
    """
    encryption_info = connector_summary.get("kafkaClusterEncryptionInTransit", {})
    encryption_type = encryption_info.get("encryptionType")

    if encryption_type:
        return encryption_type

    detail = kafkaconnect.describe_connector(connectorArn=connector_arn)
    return detail.get("kafkaClusterEncryptionInTransit", {}).get("encryptionType", "PLAINTEXT")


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
            kafkaconnect = session.client("kafkaconnect", region_name=region)
            paginator = kafkaconnect.get_paginator("list_connectors")
            connectors = []
            for page in paginator.paginate():
                connectors.extend(page.get("connectors", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "ConnectorName": "N/A",
                "ConnectorArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for connector in connectors:
            total_checked += 1
            connector_name = connector.get("connectorName", "N/A")
            connector_arn = connector.get("connectorArn", "N/A")

            try:
                encryption_type = get_encryption_type(kafkaconnect, connector_arn, connector)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "ConnectorName": connector_name,
                    "ConnectorArn": connector_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            if encryption_type == REQUIRED_ENCRYPTION_TYPE:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Encryption in transit to the Kafka cluster is set to TLS"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"Encryption in transit is set to '{encryption_type}', expected TLS"

            results.append({
                "Region": region,
                "ConnectorName": connector_name,
                "ConnectorArn": connector_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"msk_connect_encryption_in_transit_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ConnectorName", "ConnectorArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ConnectorName": row["ConnectorName"],
                "ConnectorArn": row["ConnectorArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check MSK Connect connectors have encryption in transit (TLS) enabled."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "MSK Connect - Connector Encryption in Transit Enabled"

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