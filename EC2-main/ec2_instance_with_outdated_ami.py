#!/usr/bin/env python3
"""
Check ID : ec2_instance_with_outdated_ami
Title    : EC2 instance uses a non-deprecated Amazon AMI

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

CONTROL_ID = "ec2_instance_with_outdated_ami"
CONTROL_TITLE = "EC2 instance uses a non-deprecated Amazon AMI"
from datetime import datetime, timezone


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

def fetch_images_by_id(client, image_ids):
    """Batch-fetch AMIs; returns {image_id: image_dict}. Missing IDs simply won't be in the map."""
    images = {}
    if not image_ids:
        return images
    try:
        resp = client.describe_images(ImageIds=list(image_ids))
        for img in resp.get("Images", []):
            images[img["ImageId"]] = img
    except ClientError:
        pass  # individual missing/deregistered AMIs are handled by absence from the map
    return images


def ami_is_deprecated(image):
    dep_time = image.get("DeprecationTime")
    if not dep_time:
        return False, None
    try:
        dep_dt = datetime.strptime(dep_time, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return True, dep_time  # malformed but present -> treat conservatively as deprecated
    if dep_dt <= datetime.now(timezone.utc):
        return True, dep_time
    return False, dep_time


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
            instances = []
            paginator = client.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page.get("Reservations", []):
                    instances.extend(reservation.get("Instances", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id, "Region": region, "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED",
                "Evidence": classify_error(e, "describe_instances"),
            })
            continue

        image_ids = {inst.get("ImageId") for inst in instances if inst.get("ImageId")}
        images = fetch_images_by_id(client, image_ids)

        for inst in instances:
            inst_id = inst.get("InstanceId", "N/A")
            inst_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{inst_id}"
            image_id = inst.get("ImageId", "N/A")
            total_checked += 1

            image = images.get(image_id)
            if image is None:
                non_compliant += 1
                results.append({
                    "Account": account_id, "Region": region, "ResourceId": inst_id,
                    "ResourceArn": inst_arn, "Status": "NON_COMPLIANT",
                    "Evidence": f"AMI {image_id} no longer exists (deregistered)",
                })
                continue

            deprecated, dep_time = ami_is_deprecated(image)
            if deprecated:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = f"AMI {image_id} is deprecated (DeprecationTime={dep_time})"
            else:
                compliant += 1
                status = "COMPLIANT"
                evidence = f"AMI {image_id} is not deprecated"

            results.append({
                "Account": account_id, "Region": region, "ResourceId": inst_id,
                "ResourceArn": inst_arn, "Status": status, "Evidence": evidence,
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
