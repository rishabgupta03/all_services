#!/usr/bin/env python3
"""
Control : Elastic IP address is protected by AWS Shield Advanced
Script  : shield_advanced_protection_in_associated_elastic_ips.py
"""

import argparse
import csv
import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Elastic IP address is protected by AWS Shield Advanced"
CSV_COLUMNS  = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id     = creds["AccessKeyId"],
            aws_secret_access_key = creds["SecretAccessKey"],
            aws_session_token     = creds["SessionToken"],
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

def _err_code(exc):
    return exc.response["Error"]["Code"]


def _skip(account_id, region, resource_id, resource_arn, reason):
    return {
        "Account":     account_id,
        "Region":      region,
        "ResourceId":  resource_id,
        "ResourceArn": resource_arn,
        "Status":      "SKIPPED",
        "Evidence":    reason,
    }


def _list_eips(ec2_client):
    """Return all Elastic IP allocations in the region."""
    resp = ec2_client.describe_addresses()
    return resp.get("Addresses", [])


def _get_protected_arns(shield_client):
    """
    Return a set of resource ARNs currently protected by Shield Advanced.
    Shield Advanced is a global service but protections are per-resource ARN.
    """
    paginator = shield_client.get_paginator("list_protections")
    protected = set()
    for page in paginator.paginate():
        for p in page.get("Protections", []):
            arn = p.get("ResourceArn")
            if arn:
                protected.add(arn)
    return protected


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    # Shield Advanced is a global service — client uses us-east-1
    try:
        shield_client = session.client("shield", region_name="us-east-1")
        protected_arns = _get_protected_arns(shield_client)
    except ClientError as e:
        code = _err_code(e)
        # Shield Advanced may not be subscribed — surface clearly and exit
        print(f"\n[WARN] Could not list Shield Advanced protections: {code}")
        print("       Ensure Shield Advanced is subscribed and IAM permissions are granted.\n")
        protected_arns = None  # Will mark all resources as SKIPPED

    print(f"\nRegions to Scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ec2_client = session.client("ec2", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A",
                                  f"Client init failed: {_err_code(e)}"))
            continue

        try:
            eips = _list_eips(ec2_client)
        except ClientError as e:
            code = _err_code(e)
            reason = (
                f"Access denied listing Elastic IPs: {code}"
                if code in ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation")
                else f"Error listing Elastic IPs: {code}"
            )
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A", reason))
            continue

        if not eips:
            continue

        for eip in tqdm(eips, desc=f"  {region}", leave=False):
            alloc_id  = eip.get("AllocationId", "N/A")
            public_ip = eip.get("PublicIp", "N/A")
            eip_arn   = f"arn:aws:ec2:{region}:{account_id}:eip-allocation/{alloc_id}"
            total_checked += 1

            if protected_arns is None:
                skipped += 1
                total_checked -= 1
                results.append(_skip(account_id, region, alloc_id, eip_arn,
                                      "Shield Advanced protections could not be retrieved"))
                continue

            if eip_arn in protected_arns:
                status   = "COMPLIANT"
                evidence = f"Elastic IP {public_ip} ({alloc_id}) is protected by AWS Shield Advanced"
                compliant += 1
            else:
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Elastic IP {public_ip} ({alloc_id}) is not protected by AWS Shield Advanced. "
                    f"DDoS attacks targeting this IP will not benefit from Shield Advanced mitigation."
                )
                non_compliant += 1

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  alloc_id,
                "ResourceArn": eip_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"shield_advanced_protection_in_associated_elastic_ips_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in results:
            writer.writerow({col: row.get(col, "N/A") for col in CSV_COLUMNS})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 54)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 54)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 54)
    print(f"  CONTROL       : {CONTROL_NAME}")
    print(f"  ACCOUNT       : {account_id}")
    print(f"  TOTAL CHECKED : {total_checked}")
    print(f"  COMPLIANT     : {compliant}")
    print(f"  NON-COMPLIANT : {non_compliant}")
    print(f"  SKIPPED       : {skipped}")
    print(f"  OVERALL       : {overall}")
    print(f"  CSV GENERATED : {csv_file}")
    print("=" * 54 + "\n")


if __name__ == "__main__":
    main()