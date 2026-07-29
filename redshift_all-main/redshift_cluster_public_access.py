#!/usr/bin/env python3
"""
Control     : Redshift cluster is not publicly exposed to the internet
Description : For every enabled region, lists all Redshift clusters via
              describe_clusters and checks each cluster's PubliclyAccessible
              flag.

              PubliclyAccessible = False → COMPLIANT
              PubliclyAccessible = True  → NON_COMPLIANT

              A publicly accessible cluster has its endpoint resolvable
              from the internet, bypassing VPC network controls entirely.
              Even with security groups restricting inbound traffic,
              public exposure increases the attack surface.

              PubliclyAccessible is returned directly in describe_clusters
              - no per-cluster API call needed.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Redshift Cluster Is Not Publicly Exposed To The Internet"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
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
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session, service_name):
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled   = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e, action=""):
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_clusters(redshift_client):
    """Paginate describe_clusters - returns full cluster objects."""
    clusters  = []
    paginator = redshift_client.get_paginator("describe_clusters")
    for page in paginator.paginate():
        clusters.extend(page.get("Clusters", []))
    return clusters


def public_access_status(cluster):
    """
    Returns (status: str, evidence: str).
    Includes VPC ID and endpoint in evidence so the auditor can
    assess network exposure context without opening the console.
    """
    cluster_id    = cluster.get("ClusterIdentifier",  "unknown")
    cluster_status = cluster.get("ClusterStatus",     "unknown")
    node_type     = cluster.get("NodeType",           "unknown")
    vpc_id        = cluster.get("VpcId",              "no-vpc")
    publicly_accessible = cluster.get("PubliclyAccessible", False)
    endpoint      = (cluster.get("Endpoint") or {}).get("Address", "")

    context = (
        f"node type: {node_type}, "
        f"vpc: {vpc_id}, "
        f"cluster status: {cluster_status}"
    )

    if not publicly_accessible:
        return (
            "COMPLIANT",
            f"Cluster '{cluster_id}' is not publicly accessible - "
            f"endpoint is only reachable within the VPC ({context})",
        )

    return (
        "NON_COMPLIANT",
        f"Cluster '{cluster_id}' is publicly accessible - endpoint "
        + (f"'{endpoint}' is " if endpoint else "is ")
        + f"resolvable from the internet, bypassing VPC network "
        f"controls ({context})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_service_regions(session, "redshift")
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            redshift = session.client("redshift", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            clusters = list_clusters(redshift)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "redshift:DescribeClusters"),
            })
            continue

        for cluster in clusters:
            cluster_id  = cluster.get("ClusterIdentifier", "N/A")
            cluster_arn = (
                f"arn:aws:redshift:{region}:{account_id}:"
                f"cluster:{cluster_id}"
            )

            total_checked += 1
            status, evidence = public_access_status(cluster)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  cluster_id,
                "ResourceArn": cluster_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"redshift_cluster_not_publicly_accessible_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
            ],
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
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO REDSHIFT CLUSTERS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()