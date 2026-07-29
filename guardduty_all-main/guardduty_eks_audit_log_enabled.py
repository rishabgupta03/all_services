#!/usr/bin/env python3
"""
Control: GuardDuty Detector Has EKS Audit Log Monitoring Enabled
Checks that every GuardDuty detector has the "EKS Protection - Audit Log
Monitoring" feature (API feature name: EKS_AUDIT_LOGS) turned on, which
analyzes Amazon EKS audit logs for suspicious Kubernetes API activity.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "GuardDuty EKS Audit Log Monitoring Enabled"
EKS_AUDIT_LOGS_FEATURE = "EKS_AUDIT_LOGS"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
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
def classify_error(e: ClientError):
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied for the GuardDuty API in this region",
        "UnrecognizedClientException": "Invalid credentials for this region",
        "BadRequestException": "Invalid request sent to GuardDuty API",
        "ThrottlingException": "Request throttled by AWS API",
        "OptInRequired": "Region requires opt-in / service not enabled here",
        "InternalServerErrorException": "GuardDuty service error in this region",
    }
    return reasons.get(code, f"AWS error: {code}")


def evaluate_eks_audit_log_monitoring(detector_desc):
    """
    Core control logic.
    Returns (status, evidence, feature_status)
    """
    features = detector_desc.get("Features", [])

    eks_feature = next(
        (f for f in features if f.get("Name") == EKS_AUDIT_LOGS_FEATURE), None
    )

    if eks_feature is None:
        return (
            "NON_COMPLIANT",
            "EKS Audit Log Monitoring (EKS_AUDIT_LOGS) is not configured on this detector",
            "NOT_CONFIGURED",
        )

    feature_status = eks_feature.get("Status", "DISABLED")

    if feature_status == "ENABLED":
        return (
            "COMPLIANT",
            "EKS Audit Log Monitoring is enabled",
            feature_status,
        )

    return (
        "NON_COMPLIANT",
        f"EKS Audit Log Monitoring is present but status is '{feature_status}'",
        feature_status,
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            gd_client = session.client("guardduty", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "FeatureStatus": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not create client: {e}",
            })
            continue

        try:
            detector_resp = gd_client.list_detectors()
            detector_ids = detector_resp.get("DetectorIds", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "FeatureStatus": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })
            continue

        if not detector_ids:
            total_checked += 1
            non_compliant += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": "N/A",
                "FeatureStatus": "N/A",
                "Status": "NON_COMPLIANT",
                "Evidence": "GuardDuty is not enabled in this region (no detector found)",
            })
            continue

        for detector_id in detector_ids:
            total_checked += 1
            try:
                detector_desc = gd_client.get_detector(DetectorId=detector_id)
                status, evidence, feature_status = evaluate_eks_audit_log_monitoring(detector_desc)
            except ClientError as e:
                status = "SKIPPED"
                evidence = classify_error(e)
                feature_status = "N/A"
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Unexpected error evaluating detector: {e}"
                feature_status = "N/A"

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Account": account_id,
                "Region": region,
                "DetectorId": detector_id,
                "FeatureStatus": feature_status,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"guardduty_eks_audit_log_control_{account_id}.csv"
    fieldnames = ["Account", "Region", "DetectorId", "FeatureStatus", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="GuardDuty EKS Audit Log Monitoring Control")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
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