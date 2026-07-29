#!/usr/bin/env python3
"""
Check ID : ec2_elastic_ip_unassigned
Title    : Elastic IP is associated with an instance or network interface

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

CONTROL_ID = "ec2_elastic_ip_unassigned"
CONTROL_TITLE = "Elastic IP is associated with an instance or network interface"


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

def eip_is_assigned(addr):
    return bool(addr.get("AssociationId") or addr.get("InstanceId") or addr.get("NetworkInterfaceId"))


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

        for addr in addresses:
            public_ip = addr.get("PublicIp", "N/A")
            alloc_id = addr.get("AllocationId", public_ip)
            eip_arn = f"arn:aws:ec2:{region}:{account_id}:eip-allocation/{alloc_id}"
            total_checked += 1

            if eip_is_assigned(addr):
                compliant += 1
                status = "COMPLIANT"
                evidence = f"EIP {public_ip} is associated (instance/network interface attached)"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = f"EIP {public_ip} is not associated with any instance or network interface"

            results.append({
                "Account": account_id, "Region": region, "ResourceId": alloc_id,
                "ResourceArn": eip_arn, "Status": status, "Evidence": evidence,
            })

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
