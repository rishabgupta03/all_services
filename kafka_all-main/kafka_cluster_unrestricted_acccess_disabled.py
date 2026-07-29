#!/usr/bin/env python3
"""
Control: Kafka (Amazon MSK) cluster requires authentication.

Checks every MSK cluster in every enabled region:
  - SERVERLESS clusters always require SASL/IAM authentication by design -
    there is no unauthenticated access option - automatically compliant.
  - PROVISIONED clusters are compliant only if:
      - Unauthenticated access is NOT enabled, AND
      - At least one authentication mechanism (TLS mutual auth,
        SASL/SCRAM, or SASL/IAM) IS enabled.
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


def get_auth_mechanisms(client_auth):
    """Returns (enabled_mechanisms: list[str], unauthenticated_enabled: bool)."""
    enabled = []

    tls = client_auth.get("Tls", {})
    if tls.get("Enabled", False):
        enabled.append("TLS")

    sasl = client_auth.get("Sasl", {})
    if sasl.get("Scram", {}).get("Enabled", False):
        enabled.append("SASL/SCRAM")
    if sasl.get("Iam", {}).get("Enabled", False):
        enabled.append("SASL/IAM")

    unauthenticated = client_auth.get("Unauthenticated", {})
    # If ClientAuthentication is entirely absent, MSK defaults to allowing
    # unauthenticated access - treat a missing key the same as Enabled=true.
    unauthenticated_enabled = unauthenticated.get("Enabled", not client_auth)

    return enabled, unauthenticated_enabled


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
            kafka = session.client("kafka", region_name=region)
            paginator = kafka.get_paginator("list_clusters_v2")
            clusters = []
            for page in paginator.paginate():
                clusters.extend(page.get("ClusterInfoList", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for cluster in clusters:
            total_checked += 1
            cluster_name = cluster.get("ClusterName", "N/A")
            cluster_arn = cluster.get("ClusterArn", "N/A")
            cluster_type = cluster.get("ClusterType", "UNKNOWN")

            # --- Serverless clusters always require SASL/IAM authentication ---
            if cluster_type == "SERVERLESS":
                status = "COMPLIANT"
                compliant += 1
                evidence = "Cluster is Serverless - SASL/IAM authentication is always required by design"
                results.append({
                    "Region": region,
                    "ClusterName": cluster_name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            # --- Provisioned clusters: evaluate configured auth mechanisms ---
            provisioned = cluster.get("Provisioned", {})
            client_auth = provisioned.get("ClientAuthentication", {})
            enabled_mechanisms, unauthenticated_enabled = get_auth_mechanisms(client_auth)

            if enabled_mechanisms and not unauthenticated_enabled:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Authentication is required via: {', '.join(enabled_mechanisms)}"
            elif unauthenticated_enabled:
                status = "NON_COMPLIANT"
                non_compliant += 1
                if enabled_mechanisms:
                    evidence = (
                        f"Unauthenticated access is still permitted alongside configured mechanism(s): "
                        f"{', '.join(enabled_mechanisms)}"
                    )
                else:
                    evidence = "Unauthenticated access is permitted and no authentication mechanism is configured"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "No authentication mechanism (TLS, SASL/SCRAM, or SASL/IAM) is enabled"

            results.append({
                "Region": region,
                "ClusterName": cluster_name,
                "ClusterArn": cluster_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"msk_requires_authentication_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ClusterName", "ClusterArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ClusterName": row["ClusterName"],
                "ClusterArn": row["ClusterArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check MSK Kafka clusters require authentication (no unauthenticated access allowed)."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "MSK - Kafka Cluster Requires Authentication"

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