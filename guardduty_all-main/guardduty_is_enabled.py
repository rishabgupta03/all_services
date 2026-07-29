#!/usr/bin/env python3
"""
Control   : GuardDuty Detector is Enabled and Not Suspended
Service   : Amazon GuardDuty
Scope     : Regional (checked across all opted-in regions)
"""

import argparse
import csv
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "GuardDuty Detector Enabled and Not Suspended"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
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
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "OptInRequired": "Region not opted-in / service not subscribed",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "InvalidAccessException": "GuardDuty not accessible in this region",
    }
    return reasons.get(code, f"AWS error ({code})")


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("guardduty", region_name=region)
            detector_ids = client.list_detectors().get("DetectorIds", [])
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            evidence = classify_client_error(e) if isinstance(e, ClientError) else "Region endpoint unreachable"
            results.append({
                "Region": region,
                "DetectorId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence,
            })
            continue

        # No detector at all in this region -> control fails (GuardDuty not enabled)
        if not detector_ids:
            total_checked += 1
            non_compliant += 1
            results.append({
                "Region": region,
                "DetectorId": "N/A",
                "ResourceArn": f"arn:aws:guardduty:{region}:{account_id}:detector/N/A",
                "Status": "NON_COMPLIANT",
                "Evidence": "No GuardDuty detector found in this region",
            })
            continue

        for detector_id in detector_ids:
            total_checked += 1
            resource_arn = f"arn:aws:guardduty:{region}:{account_id}:detector/{detector_id}"
            try:
                detail = client.get_detector(DetectorId=detector_id)
                status = detail.get("Status", "UNKNOWN")  # ENABLED / DISABLED

                if status == "ENABLED":
                    compliant += 1
                    results.append({
                        "Region": region,
                        "DetectorId": detector_id,
                        "ResourceArn": resource_arn,
                        "Status": "COMPLIANT",
                        "Evidence": "GuardDuty detector is enabled and not suspended",
                    })
                else:
                    non_compliant += 1
                    results.append({
                        "Region": region,
                        "DetectorId": detector_id,
                        "ResourceArn": resource_arn,
                        "Status": "NON_COMPLIANT",
                        "Evidence": f"GuardDuty detector status is '{status}' (suspended/disabled)",
                    })

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "DetectorId": detector_id,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_client_error(e),
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"guardduty_enabled_check_{account_id}.csv"
    fieldnames = ["Account", "Region", "DetectorId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions = get_regions(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()