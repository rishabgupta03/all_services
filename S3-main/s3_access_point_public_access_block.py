#!/usr/bin/env python3
"""
Control : S3 access point has all block public access settings enabled

Logic   :
  For every S3 access point in every enabled region, ALL four Block
  Public Access (BPA) settings must be True in the access point's
  PublicAccessBlockConfiguration.

  All four must be True for COMPLIANT:
    BlockPublicAcls      = True
    IgnorePublicAcls     = True
    BlockPublicPolicy    = True
    RestrictPublicBuckets = True

  If ANY one is False or missing → NON_COMPLIANT

  If PublicAccessBlockConfiguration is entirely absent from the
  access point → treat all four as False → NON_COMPLIANT

  API notes:
    - Client: s3control (NOT s3)
    - list_access_points requires AccountId parameter
    - get_access_point returns PublicAccessBlockConfiguration
    - Pagination: NextToken
    - ARN: arn:aws:s3:{region}:{account}:accesspoint/{name}
    - NetworkOrigin: Internet or VPC — control applies to BOTH
    - S3 access points are regional — each region scanned separately

  Two-step API flow:
    Step 1: list_access_points(AccountId, Bucket=None)
            → list all access points in region
    Step 2: get_access_point(AccountId, Name)
            → get PublicAccessBlockConfiguration per access point
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "S3 access point has all block public access settings enabled"

BPA_SETTINGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
]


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
def list_all_access_points(client, account_id):
    """
    Paginate list_access_points for all access points in the region.
    AccountId is required. No Bucket filter = list all access points.
    Returns list of access point summary dicts.
    """
    access_points = []
    kwargs        = {"AccountId": account_id}
    while True:
        resp = client.list_access_points(**kwargs)
        access_points.extend(resp.get("AccessPointList", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
        kwargs["NextToken"] = next_token
    return access_points


def evaluate_bpa(bpa_config):
    """
    Check all four BPA settings.
    Returns (all_enabled, failed_settings, bpa_values_dict).
    """
    if not bpa_config:
        return (
            False,
            BPA_SETTINGS,   # all four considered missing/False
            {s: False for s in BPA_SETTINGS},
        )

    bpa_values  = {s: bpa_config.get(s, False) for s in BPA_SETTINGS}
    failed      = [s for s, v in bpa_values.items() if not v]
    all_enabled = len(failed) == 0
    return all_enabled, failed, bpa_values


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
            client        = session.client(
                "s3control", region_name=region)
            access_points = list_all_access_points(client, account_id)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not access_points:
            continue

        for ap in tqdm(access_points, desc=f"  {region}", leave=False):
            ap_name   = ap.get("Name", "N/A")
            ap_bucket = ap.get("Bucket", "N/A")
            ap_arn    = (
                ap.get("AccessPointArn") or
                f"arn:aws:s3:{region}:{account_id}:accesspoint/{ap_name}"
            )
            network_origin = ap.get("NetworkOrigin", "N/A")

            # ── Step 2: get full access point details ──────────────────
            try:
                detail     = client.get_access_point(
                    AccountId=account_id, Name=ap_name)
                bpa_config = detail.get(
                    "PublicAccessBlockConfiguration", {})
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, ap_name, ap_arn,
                    ap_bucket, network_origin,
                    "N/A", "N/A", "N/A", "N/A", "SKIPPED",
                    f"get_access_point failed: {code}",
                ))
                continue

            all_enabled, failed_settings, bpa_values = \
                evaluate_bpa(bpa_config)
            total_checked += 1

            bpa_block  = str(bpa_values.get("BlockPublicAcls", False))
            bpa_ignore = str(bpa_values.get("IgnorePublicAcls", False))
            bpa_policy = str(bpa_values.get("BlockPublicPolicy", False))
            bpa_restr  = str(bpa_values.get("RestrictPublicBuckets", False))

            if all_enabled:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"All 4 Block Public Access settings are True for "
                    f"access point '{ap_name}' (bucket: {ap_bucket}, "
                    f"network: {network_origin}): "
                    "BlockPublicAcls=True, IgnorePublicAcls=True, "
                    "BlockPublicPolicy=True, RestrictPublicBuckets=True."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                absent_note = (
                    " (PublicAccessBlockConfiguration entirely absent — "
                    "all settings default to False)"
                    if not bpa_config else ""
                )
                evidence = (
                    f"{len(failed_settings)} BPA setting(s) are False/missing "
                    f"for access point '{ap_name}' "
                    f"(bucket: {ap_bucket}, network: {network_origin})"
                    f"{absent_note}: "
                    f"{', '.join(failed_settings)}. "
                    "All four settings must be True to fully block public "
                    "access to this access point."
                )

            results.append(_row(
                account_id, region, ap_name, ap_arn,
                ap_bucket, network_origin,
                bpa_block, bpa_ignore, bpa_policy, bpa_restr,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, ap_name, ap_arn,
         bucket, network_origin,
         block_acls, ignore_acls, block_policy,
         restrict_buckets, status, evidence):
    return {
        "Account":               account,
        "Region":                region,
        "AccessPointName":       ap_name,
        "ResourceArn":           ap_arn,
        "Bucket":                bucket,
        "NetworkOrigin":         network_origin,
        "BlockPublicAcls":       block_acls,
        "IgnorePublicAcls":      ignore_acls,
        "BlockPublicPolicy":     block_policy,
        "RestrictPublicBuckets": restrict_buckets,
        "Status":                status,
        "Evidence":              evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"s3_access_point_block_public_access_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "AccessPointName", "ResourceArn",
        "Bucket", "NetworkOrigin",
        "BlockPublicAcls", "IgnorePublicAcls",
        "BlockPublicPolicy", "RestrictPublicBuckets",
        "Status", "Evidence",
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
        description=(
            "Check: S3 access point has all block public "
            "access settings enabled"
        )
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