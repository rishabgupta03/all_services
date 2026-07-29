#!/usr/bin/env python3
"""
Check ID : elbv2_nlb_tls_termination_enabled
Title    : ELBv2 Network Load Balancer has TLS termination enabled

Applies only to Network Load Balancers. Compliant when at least one
listener uses protocol "TLS" (meaning the NLB terminates TLS itself,
rather than passing raw TCP through to the backend). NLBs with only
TCP/UDP listeners are NON_COMPLIANT. Non-NLB load balancers are
SKIPPED as not applicable.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "elbv2_nlb_tls_termination_enabled"
CONTROL_TITLE = "ELBv2 Network Load Balancer has TLS termination enabled"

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


def list_load_balancers(elbv2):
    lbs = []
    paginator = elbv2.get_paginator("describe_load_balancers")
    for page in paginator.paginate():
        lbs.extend(page.get("LoadBalancers", []))
    return lbs


def list_listeners(elbv2, lb_arn):
    listeners = []
    paginator = elbv2.get_paginator("describe_listeners")
    for page in paginator.paginate(LoadBalancerArn=lb_arn):
        listeners.extend(page.get("Listeners", []))
    return listeners


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            elbv2 = session.client("elbv2", region_name=region)
            lbs = list_load_balancers(elbv2)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list load balancers: {classify_error(e)}",
            })
            continue

        for lb in tqdm(lbs, desc=f"{region}", leave=False):
            lb_arn = lb.get("LoadBalancerArn")
            lb_name = lb.get("LoadBalancerName")

            if lb.get("Type") != "network":
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": f"Load balancer type is '{lb.get('Type')}', control applies only to NLB",
                })
                continue

            total_checked += 1
            try:
                listeners = list_listeners(elbv2, lb_arn)
            except ClientError as e:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": f"Could not list listeners: {classify_error(e)}",
                })
                continue

            tls_listeners = [l for l in listeners if l.get("Protocol") == "TLS"]

            if tls_listeners:
                compliant += 1
                status = "COMPLIANT"
                ports = ", ".join(str(l.get("Port")) for l in tls_listeners)
                evidence = f"TLS termination configured on port(s): {ports}"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"
                protos = ", ".join(sorted({l.get("Protocol") for l in listeners})) or "no listeners"
                evidence = f"No TLS listener found; NLB listener protocol(s): {protos}"

            results.append({
                "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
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
