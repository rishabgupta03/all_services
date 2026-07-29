#!/usr/bin/env python3
"""
Control: AWS Storage Gateway is not hosted on EC2.

Checks every Storage Gateway in every enabled region and verifies that its
HostEnvironment is not "EC2". Gateways deployed as an EC2 AMI are generally
discouraged in favor of on-premises (VMware, Hyper-V, KVM) or hardware
appliance deployments, depending on organizational policy.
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


NON_COMPLIANT_HOST_ENVIRONMENT = "EC2"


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
            sgw = session.client("storagegateway", region_name=region)
            paginator = sgw.get_paginator("list_gateways")
            gateways = []
            for page in paginator.paginate():
                gateways.extend(page.get("Gateways", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "GatewayId": "N/A",
                "GatewayArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for gw in gateways:
            total_checked += 1
            gateway_id = gw.get("GatewayId", "N/A")
            gateway_arn = gw.get("GatewayARN", "N/A")

            try:
                detail = sgw.describe_gateway_information(GatewayARN=gateway_arn)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "GatewayId": gateway_id,
                    "GatewayArn": gateway_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            host_environment = detail.get("HostEnvironment", "UNKNOWN")

            if host_environment != NON_COMPLIANT_HOST_ENVIRONMENT:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Gateway is hosted on '{host_environment}', not EC2"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Gateway is hosted on EC2"

            results.append({
                "Region": region,
                "GatewayId": gateway_id,
                "GatewayArn": gateway_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"storagegateway_not_on_ec2_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "GatewayId", "GatewayArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "GatewayId": row["GatewayId"],
                "GatewayArn": row["GatewayArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Storage Gateways are not hosted on EC2."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Storage Gateway - Not Hosted on EC2"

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