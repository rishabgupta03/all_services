#!/usr/bin/env python3
"""
Check ID : elbv2_insecure_ssl_ciphers
Title    : ELBv2 load balancer uses a secure SSL policy on HTTPS listeners

For each listener using protocol HTTPS or TLS, the SslPolicy is
checked against a list of known-legacy/weak predefined ELB security
policies (those that still allow TLS 1.0/1.1 or weak ciphers, e.g.
ELBSecurityPolicy-2016-08, ELBSecurityPolicy-TLS-1-0-2015-04). Any
such legacy policy is NON_COMPLIANT; modern policies (TLS1.2+ only,
FS, TLS1.3 families) are COMPLIANT. Load balancers with no
HTTPS/TLS listener are SKIPPED as not applicable.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "elbv2_insecure_ssl_ciphers"
CONTROL_TITLE = "ELBv2 load balancer uses a secure SSL policy on HTTPS listeners"

# Predefined ELB security policies known to still permit TLS 1.0/1.1 or weak ciphers.
LEGACY_SSL_POLICIES = {
    "elbsecuritypolicy-2015-05",
    "elbsecuritypolicy-2016-08",
    "elbsecuritypolicy-tls-1-0-2015-04",
    "elbsecuritypolicy-tls-1-1-2017-01",
    "elbsecuritypolicy-2015-03",
    "elbsecuritypolicy-2015-02",
    "elbsecuritypolicy-tls10-2016-08",
    "elbsecuritypolicy-tls10-1-2-2019-08",
}
LISTENER_PROTOCOLS = {"HTTPS", "TLS"}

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

            try:
                listeners = list_listeners(elbv2, lb_arn)
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": f"Could not list listeners: {classify_error(e)}",
                })
                continue

            tls_listeners = [l for l in listeners if l.get("Protocol") in LISTENER_PROTOCOLS]

            if not tls_listeners:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": lb_name, "ResourceArn": lb_arn,
                    "Status": "SKIPPED", "Evidence": "No HTTPS/TLS listener configured; SSL policy not applicable",
                })
                continue

            total_checked += 1
            offending = []
            for l in tls_listeners:
                policy = (l.get("SslPolicy") or "").lower()
                if policy in LEGACY_SSL_POLICIES or not policy:
                    offending.append(f'port {l.get("Port")}:{l.get("SslPolicy") or "none"}')

            if offending:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = "Listener(s) using a legacy/weak SSL policy: " + ", ".join(offending)
            else:
                compliant += 1
                status = "COMPLIANT"
                policies = ", ".join(sorted({l.get("SslPolicy") for l in tls_listeners if l.get("SslPolicy")}))
                evidence = f"All HTTPS/TLS listeners use a modern SSL policy: {policies}"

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
