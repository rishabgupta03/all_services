#!/usr/bin/env python3
"""
CONTROL: EKS Cluster Private Endpoint Access Enabled
Checks every EKS cluster in every enabled region for
resourcesVpcConfig.endpointPrivateAccess == True.
"""
import argparse
import csv
from datetime import datetime

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError

CONTROL_NAME = "EKS Cluster Private Endpoint Access"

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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e: ClientError) -> str:
    """Map a boto3 ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - missing IAM permissions",
        "UnauthorizedOperation": "Access denied - missing IAM permissions",
        "AccessDenied": "Access denied - missing IAM permissions",
        "ThrottlingException": "API throttled by AWS - retry later",
        "Throttling": "API throttled by AWS - retry later",
        "ResourceNotFoundException": "Resource not found (may have been deleted mid-scan)",
        "OptInRequired": "Region not opted in for this account",
        "InvalidClientTokenId": "Invalid/expired credentials for this region",
        "ExpiredTokenException": "Session token expired",
    }
    return f"{code}: {reasons.get(code, e.response.get('Error', {}).get('Message', str(e)))}"


def build_evidence(private_access: bool, public_access: bool, public_cidrs: list) -> str:
    """Human-readable explanation of why a cluster is compliant/non-compliant."""
    if private_access and not public_access:
        return "Private endpoint access enabled; public endpoint access disabled"
    if private_access and public_access:
        cidrs = ", ".join(public_cidrs) if public_cidrs else "0.0.0.0/0 (unrestricted)"
        return f"Private endpoint access enabled, but public endpoint access is ALSO enabled (CIDRs: {cidrs})"
    return "Private endpoint access is disabled - cluster API server is not reachable from within the VPC privately"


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

    print(f"\n[*] Account: {account_id}")
    print(f"[*] Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            eks = session.client("eks", region_name=region)
            paginator = eks.get_paginator("list_clusters")
            cluster_names = []
            for page in paginator.paginate():
                cluster_names.extend(page.get("clusters", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ClusterName": "N/A",
                "ClusterArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not cluster_names:
            continue  # nothing to check in this region; not a skip, just empty

        for name in cluster_names:
            total_checked += 1
            try:
                desc = eks.describe_cluster(name=name)["cluster"]
                cluster_arn = desc.get("arn", f"arn:aws:eks:{region}:{account_id}:cluster/{name}")
                vpc_config = desc.get("resourcesVpcConfig", {})
                private_access = vpc_config.get("endpointPrivateAccess", False)
                public_access = vpc_config.get("endpointPublicAccess", True)
                public_cidrs = vpc_config.get("publicAccessCidrs", [])

                evidence = build_evidence(private_access, public_access, public_cidrs)

                if private_access:
                    status = "COMPLIANT"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1

                results.append({
                    "Region": region,
                    "ClusterName": name,
                    "ClusterArn": cluster_arn,
                    "Status": status,
                    "Evidence": evidence,
                })

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "ClusterName": name,
                    "ClusterArn": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e),
                })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"eks_private_endpoint_access_{account_id}_{timestamp}.csv"
    fieldnames = ["Region", "ClusterName", "ClusterArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="EKS Cluster Private Endpoint Access Control")
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print("=" * 60)

    try:
        session = get_session(args.role_arn)
    except (ClientError, NoCredentialsError) as e:
        print(f"[!] Failed to establish AWS session: {e}")
        return

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    csv_file = write_csv(results, account_id)

    if total_checked == 0:
        overall = "INSUFFICIENT_DATA"
    elif non_compliant == 0:
        overall = "COMPLIANT"
    else:
        overall = "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL NAME:        {CONTROL_NAME}")
    print(f"ACCOUNT:             {account_id}")
    print(f"TOTAL CHECKED:       {total_checked}")
    print(f"COMPLIANT:           {compliant}")
    print(f"NON-COMPLIANT:       {non_compliant}")
    print(f"SKIPPED:             {skipped}")
    print(f"OVERALL STATUS:      {overall}")
    print(f"CSV GENERATED:       {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()