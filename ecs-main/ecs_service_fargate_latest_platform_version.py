#!/usr/bin/env python3
"""
Check ID : ecs_service_fargate_latest_platform_version
Title    : ECS Fargate service uses the latest Fargate platform version

Applies only to services running on Fargate (launchType == FARGATE, or
a capacityProviderStrategy that references a FARGATE/FARGATE_SPOT
capacity provider). Compliant when "platformVersion" is set to the
literal value "LATEST", which tells AWS to always run the newest
released platform version. A pinned specific version (e.g. "1.4.0")
is flagged NON_COMPLIANT because it can silently fall behind.
Non-Fargate (EC2 launch type) services are SKIPPED as not applicable.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "ecs_service_fargate_latest_platform_version"
CONTROL_TITLE = "ECS Fargate service uses the latest Fargate platform version"

FARGATE_PROVIDERS = {"FARGATE", "FARGATE_SPOT"}


def chunked(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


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


def uses_fargate(svc):
    if svc.get("launchType") == "FARGATE":
        return True
    for strat in svc.get("capacityProviderStrategy", []):
        if strat.get("capacityProvider") in FARGATE_PROVIDERS:
            return True
    return False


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

            for batch in chunked(service_arns, 10):
                try:
                    desc = ecs.describe_services(cluster=cluster_arn, services=batch)
                except ClientError as e:
                    skipped += len(batch)
                    for svc_arn in batch:
                        results.append({
                            "Region": region, "ResourceId": svc_arn, "ResourceArn": svc_arn,
                            "Status": "SKIPPED", "Evidence": f"Could not describe service: {classify_error(e)}",
                        })
                    continue

                for svc in desc.get("services", []):
                    svc_arn = svc.get("serviceArn")

                    if not uses_fargate(svc):
                        skipped += 1
                        results.append({
                            "Region": region, "ResourceId": svc.get("serviceName"), "ResourceArn": svc_arn,
                            "Status": "SKIPPED", "Evidence": "Service does not run on Fargate (EC2 launch type); platform version not applicable",
                        })
                        continue

                    total_checked += 1
                    platform_version = svc.get("platformVersion", "LATEST")

                    if platform_version.upper() == "LATEST":
                        compliant += 1
                        status = "COMPLIANT"
                        evidence = "platformVersion is 'LATEST'; AWS always runs the newest Fargate platform"
                    else:
                        non_compliant += 1
                        status = "NON_COMPLIANT"
                        evidence = f"platformVersion is pinned to '{platform_version}', may fall behind the latest release"

                    results.append({
                        "Region": region, "ResourceId": svc.get("serviceName"), "ResourceArn": svc_arn,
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
