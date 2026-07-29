#!/usr/bin/env python3
"""
Check ID : ecs_task_set_no_assign_public_ip
Title    : ECS task set does not automatically assign a public IP address

Applies to task sets using awsvpc network mode. Compliant when
networkConfiguration.awsvpcConfiguration.assignPublicIp is DISABLED
(or the task set does not use awsvpc at all).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "ecs_task_set_no_assign_public_ip"
CONTROL_TITLE = "ECS task set does not automatically assign a public IP address"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")["Credentials"]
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
def classify_error(e):
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("ExpiredToken", "InvalidClientTokenId", "AuthFailure"):
        return f"Auth issue ({code})"
    if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    if code in ("OptInRequired", "UnsupportedOperationException"):
        return f"Region/feature not available ({code})"
    return f"AWS error ({code})"


def list_cluster_arns(ecs):
    arns = []
    paginator = ecs.get_paginator("list_clusters")
    for page in paginator.paginate():
        arns.extend(page.get("clusterArns", []))
    return arns


def list_service_arns(ecs, cluster_arn):
    arns = []
    paginator = ecs.get_paginator("list_services")
    for page in paginator.paginate(cluster=cluster_arn):
        arns.extend(page.get("serviceArns", []))
    return arns


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ecs = session.client("ecs", region_name=region)
            cluster_arns = list_cluster_arns(ecs)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list clusters: {classify_error(e)}",
            })
            continue

        for cluster_arn in tqdm(cluster_arns, desc=f"{region}: clusters", leave=False):
            try:
                service_arns = list_service_arns(ecs, cluster_arn)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": cluster_arn, "ResourceArn": cluster_arn,
                    "Status": "SKIPPED", "Evidence": f"Could not list services: {classify_error(e)}",
                })
                continue

            for service_arn in service_arns:
                try:
                    task_sets = ecs.describe_task_sets(cluster=cluster_arn, service=service_arn).get("taskSets", [])
                except ClientError as e:
                    skipped += 1
                    results.append({
                        "Region": region, "ResourceId": service_arn, "ResourceArn": service_arn,
                        "Status": "SKIPPED", "Evidence": f"Could not describe task sets: {classify_error(e)}",
                    })
                    continue

                for ts in task_sets:
                    total_checked += 1
                    ts_arn = ts.get("taskSetArn")
                    net_cfg = (ts.get("networkConfiguration") or {}).get("awsvpcConfiguration")

                    if not net_cfg:
                        compliant += 1
                        status = "COMPLIANT"
                        evidence = "Task set does not use awsvpc network mode; public IP assignment not applicable"
                    elif net_cfg.get("assignPublicIp") == "ENABLED":
                        non_compliant += 1
                        status = "NON_COMPLIANT"
                        evidence = "assignPublicIp is ENABLED in task set network configuration"
                    else:
                        compliant += 1
                        status = "COMPLIANT"
                        evidence = "assignPublicIp is DISABLED in task set network configuration"

                    results.append({
                        "Region": region, "ResourceId": ts.get("id", ts_arn), "ResourceArn": ts_arn,
                        "Status": status, "Evidence": evidence,
                    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"{CONTROL_NAME}_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"])
        writer.writeheader()
        for r in results:
            writer.writerow({"Account": account_id, **r})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"ERROR: Could not authenticate - {e}")
        sys.exit(1)

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL       : {CONTROL_NAME}")
    print(f"ACCOUNT       : {account_id}")
    print("=" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Generated : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
