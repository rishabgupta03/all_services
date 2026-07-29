#!/usr/bin/env python3
"""
Check ID : elbv2_internet_facing
Title    : Application Load Balancer is not publicly accessible (no
           inbound TCP from 0.0.0.0/0 or ::/0)

Applies only to Application Load Balancers. Compliant when NONE of the
security groups attached to the ALB allow inbound TCP (or ALL
protocols, -1) from 0.0.0.0/0 or ::/0. Load balancer Scheme
("internet-facing" vs "internal") is reported as context but the
actual compliance decision is based on the security group rules, per
the control title.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "elbv2_internet_facing"
CONTROL_TITLE = "Application Load Balancer is not publicly accessible (no inbound TCP from 0.0.0.0/0 or ::/0)"

OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"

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


def is_tcp_or_all(perm):
    proto = perm.get("IpProtocol")
    return proto in ("tcp", "-1")


def sg_allows_open_ingress(sg):
    for perm in sg.get("IpPermissions", []):
        if not is_tcp_or_all(perm):
            continue
        for r in perm.get("IpRanges", []):
            if r.get("CidrIp") == OPEN_IPV4:
                return True
        for r in perm.get("Ipv6Ranges", []):
            if r.get("CidrIpv6") == OPEN_IPV6:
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
            elbv2 = session.client("elbv2", region_name=region)
            ec2 = session.client("ec2", region_name=region)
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

            if lb.get("Type") != "application":
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": f"Load balancer type is '{lb.get('Type')}', control applies only to ALB",
                })
                continue

            sg_ids = lb.get("SecurityGroups", [])
            if not sg_ids:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": "ALB has no associated security groups to evaluate",
                })
                continue

            total_checked += 1
            try:
                sgs = ec2.describe_security_groups(GroupIds=sg_ids).get("SecurityGroups", [])
            except ClientError as e:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": f"Could not describe security groups: {classify_error(e)}",
                })
                continue

            open_sgs = [sg.get("GroupId") for sg in sgs if sg_allows_open_ingress(sg)]

            if open_sgs:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = f"Scheme={lb.get('Scheme')}; security group(s) allow inbound TCP from 0.0.0.0/0 or ::/0: " + ", ".join(open_sgs)
            else:
                compliant += 1
                status = "COMPLIANT"
                evidence = f"Scheme={lb.get('Scheme')}; no attached security group allows inbound TCP from 0.0.0.0/0 or ::/0"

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
