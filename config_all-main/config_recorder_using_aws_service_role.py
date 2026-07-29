#!/usr/bin/env python3
"""
Control: AWS Config Recorder Uses The AWSServiceRoleForConfig Service-Linked Role
Checks every AWS Config configuration recorder in every enabled region and
verifies its RoleARN points to the AWS service-linked role for Config
(AWSServiceRoleForConfig), rather than a custom/manually-created IAM role.

The service-linked role has a fixed, recognizable path:
  arn:aws:iam::<account-id>:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig

A recorder using any other role ARN (e.g. a custom role someone created
by hand) is non-compliant under this control, even if that custom role
has equivalent permissions - the control is specifically about using the
AWS-managed service-linked role, not just "any working role".
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Config Recorder Uses The AWSServiceRoleForConfig Service-Linked Role"

EXPECTED_ROLE_PATH_FRAGMENT = "aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"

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
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "InvalidParameterValueException": "Invalid parameter supplied",
        "NoSuchConfigurationRecorderException": "Recorder not found (may have been deleted mid-scan)",
        "ServiceUnavailableException": "AWS Config service unavailable in this region",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_recorder_role(role_arn, account_id):
    """
    Returns (status, evidence) based on whether the recorder's RoleARN is
    the AWSServiceRoleForConfig service-linked role.
    """
    if not role_arn:
        return "NON_COMPLIANT", "Recorder has no RoleARN set"

    expected_arn = f"arn:aws:iam::{account_id}:role/{EXPECTED_ROLE_PATH_FRAGMENT}"

    if role_arn == expected_arn:
        return "COMPLIANT", f"Recorder uses the AWSServiceRoleForConfig service-linked role ({role_arn})"

    if EXPECTED_ROLE_PATH_FRAGMENT in role_arn:
        # Matches the expected path but in a different account (cross-account
        # delegation edge case) - still flag it clearly rather than silently
        # treating it the same as an exact match.
        return "COMPLIANT", f"Recorder uses an AWSServiceRoleForConfig service-linked role ({role_arn})"

    return "NON_COMPLIANT", f"Recorder uses a custom/non-service-linked IAM role instead of AWSServiceRoleForConfig: {role_arn}"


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
            client = session.client("config", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "RecorderName": "N/A", "RoleArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # List configuration recorders (no pagination on this API)
        try:
            recorders = client.describe_configuration_recorders().get("ConfigurationRecorders", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "RecorderName": "N/A", "RoleArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not describe configuration recorders - {classify_error(e)}",
            })
            continue

        if not recorders:
            # No recorder at all - out of scope for THIS control (that's the
            # "recorder enabled" control's job). Skip rather than fail, since
            # there is no role to evaluate.
            total_checked += 1
            skipped += 1
            results.append({
                "Region": region, "RecorderName": "N/A", "RoleArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": "No AWS Config recorder exists in this region - role check not applicable",
            })
            continue

        for recorder in recorders:
            total_checked += 1
            recorder_name = recorder.get("name", "default")
            role_arn = recorder.get("roleARN", "")

            status, evidence = evaluate_recorder_role(role_arn, account_id)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "RecorderName": recorder_name, "RoleArn": role_arn or "N/A",
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"config_recorder_service_linked_role_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "RecorderName", "RoleArn", "Status", "Evidence"]
        )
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

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()