#!/usr/bin/env python3
"""
Control : Lightsail static IP is associated with an instance

Logic   :
  For every Lightsail static IP in every enabled region,
  isAttached must be True and attachedTo must contain an instance name.

  isAttached = True  + attachedTo present → COMPLIANT
  isAttached = False + attachedTo absent  → NON_COMPLIANT

  Why this matters:
    An unattached static IP is allocated but not in use. It:
      1. Incurs charges (AWS bills for unattached static IPs)
      2. Represents a wasted resource that should be cleaned up
      3. Could be reassigned/hijacked if left orphaned
    Every allocated static IP should always be attached to an instance.

  API: get_static_ips
    - Returns isAttached (boolean) and attachedTo (string, absent if not attached)
    - ARN is directly returned in response
    - Pagination: nextPageToken / pageToken (Lightsail pattern)
    - Single call returns full details — no secondary per-resource call needed
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Lightsail static IP is associated with an instance"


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
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def list_all_static_ips(client):
    """
    Paginate get_static_ips using Lightsail nextPageToken / pageToken.
    Returns list of static IP dicts.
    """
    static_ips = []
    kwargs     = {}
    while True:
        resp = client.get_static_ips(**kwargs)
        static_ips.extend(resp.get("staticIps", []))
        next_token = resp.get("nextPageToken")
        if not next_token:
            break
        kwargs["pageToken"] = next_token
    return static_ips


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client     = session.client("lightsail", region_name=region)
            static_ips = list_all_static_ips(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            # Lightsail not available in this region — silent skip
            if code in ("UnsupportedRegionException",
                        "InvalidInputException",
                        "RegionDisabledException"):
                continue
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not static_ips:
            continue

        for ip in tqdm(static_ips, desc=f"  {region}", leave=False):
            ip_name    = ip.get("name", "N/A")
            ip_arn     = ip.get("arn", "N/A")
            ip_address = ip.get("ipAddress", "N/A")
            is_attached = ip.get("isAttached", False)
            attached_to = ip.get("attachedTo", "N/A")
            ip_region  = ip.get("location", {}).get("regionName", region)

            total_checked += 1

            if is_attached and attached_to and attached_to != "N/A":
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Static IP '{ip_name}' ({ip_address}) is attached "
                    f"to instance '{attached_to}'. "
                    "IP is in use and associated with an active resource."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Static IP '{ip_name}' ({ip_address}) is NOT attached "
                    "to any instance. "
                    "Unattached static IPs incur charges and represent "
                    "unused resources. Attach it to a Lightsail instance "
                    "or release it to avoid unnecessary costs."
                )

            results.append(_row(
                account_id, ip_region, ip_name, ip_arn,
                ip_address, attached_to,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, ip_name, ip_arn,
         ip_address, attached_to, status, evidence):
    return {
        "Account":      account,
        "Region":       region,
        "StaticIPName": ip_name,
        "ResourceArn":  ip_arn,
        "IPAddress":    ip_address,
        "AttachedTo":   attached_to,
        "Status":       status,
        "Evidence":     evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"lightsail_static_ip_associated_with_instance_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "StaticIPName", "ResourceArn",
        "IPAddress", "AttachedTo", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: Lightsail static IP is associated with an instance"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()