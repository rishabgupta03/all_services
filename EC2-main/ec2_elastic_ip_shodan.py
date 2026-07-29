#!/usr/bin/env python3
"""
Check ID : ec2_elastic_ip_shodan
Title    : EC2 Elastic IP address is not listed in Shodan

Standalone compliance check script. Scans all enabled AWS regions
(unless the resource is global) and reports COMPLIANT / NON_COMPLIANT /
SKIPPED per resource, then writes a CSV and prints a standard summary.
"""

import argparse
import base64
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_ID = "ec2_elastic_ip_shodan"
CONTROL_TITLE = "EC2 Elastic IP address is not listed in Shodan"
import json
import time
import urllib.request
import urllib.error


# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    """Assume the given role if provided, otherwise fall back to default creds."""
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
    """All enabled regions: opted-in + opt-in-not-required (standard region set)."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# ERROR HANDLING (compact, but classified -- not raw dumps)
# ==================================================

def classify_error(e, context=""):
    """
    Turn a ClientError into a short, human-readable SKIPPED reason.
    Keeps error handling to one place instead of duplicating try/except logic.
    """
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        reason = "Access denied"
    elif code in ("AuthFailure", "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException"):
        reason = "Auth/credential failure"
    elif code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        reason = "API throttled"
    elif code in ("OptInRequired", "UnsupportedOperation", "InvalidAction"):
        reason = "Unsupported / not opted into region"
    else:
        reason = code
    return f"SKIPPED - {reason}" + (f" ({context})" if context else "")


# ==================================================
# HELPERS
# ==================================================

SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
REQUEST_TIMEOUT_SECONDS = 5


def check_ip_in_shodan(ip_address):
    """
    Query Shodan's free InternetDB API for a public IP.
    Returns (status, evidence):
      status: "COMPLIANT" | "NON_COMPLIANT" | "SKIPPED"
    A 404 means the IP has no InternetDB record (not indexed) -> compliant.
    Any other HTTP/network error is treated as SKIPPED, not a failure.
    """
    url = SHODAN_INTERNETDB_URL.format(ip=ip_address)
    try:
        with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return "COMPLIANT", "No Shodan InternetDB record found for this IP"
        return "SKIPPED", f"Shodan lookup failed (HTTP {e.code})"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return "SKIPPED", f"Shodan lookup failed ({e})"
    except (ValueError, json.JSONDecodeError):
        return "SKIPPED", "Shodan lookup returned unparseable data"

    ports = data.get("ports", [])
    vulns = data.get("vulns", [])
    if ports or vulns:
        return "NON_COMPLIANT", f"Listed in Shodan InternetDB (open ports: {ports}, vulns: {vulns})"
    return "COMPLIANT", "Shodan InternetDB record exists but shows no open ports/vulns"


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("ec2", region_name=region)
            addresses = client.describe_addresses().get("Addresses", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id, "Region": region, "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED",
                "Evidence": classify_error(e, "describe_addresses"),
            })
            continue

        for addr in tqdm(addresses, desc=f"  {region} EIPs", leave=False):
            public_ip = addr.get("PublicIp")
            alloc_id = addr.get("AllocationId", public_ip or "N/A")
            eip_arn = f"arn:aws:ec2:{region}:{account_id}:eip-allocation/{alloc_id}"
            if not public_ip:
                continue
            total_checked += 1

            status, evidence = check_ip_in_shodan(public_ip)
            if status == "NON_COMPLIANT":
                non_compliant += 1
            elif status == "COMPLIANT":
                compliant += 1
            else:
                skipped += 1

            results.append({
                "Account": account_id, "Region": region, "ResourceId": public_ip,
                "ResourceArn": eip_arn, "Status": status, "Evidence": evidence,
            })
            time.sleep(0.2)  # gentle pacing against the free InternetDB endpoint

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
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
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", dest="role_arn", default=None,
                         help="IAM role ARN to assume (optional)")
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"[FATAL] Could not authenticate: {e}")
        sys.exit(1)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_ID}")
    print(f"TITLE   : {CONTROL_TITLE}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file} generated")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
