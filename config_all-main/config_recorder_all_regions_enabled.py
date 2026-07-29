#!/usr/bin/env python3
"""
Control: AWS Config Recorder Is Enabled And Not In Failure State Or Disabled
Checks every AWS Config configuration recorder in every enabled region.
A region is only compliant if:
  1. A configuration recorder exists, AND
  2. It is actively recording (recording = True), AND
  3. Its last delivery/recording status is not FAILURE.

Note: AWS Config recorders are regional. A region with NO recorder at all
is treated as NON_COMPLIANT (not skipped), since the control explicitly
requires the recorder to be "enabled" - absence of a recorder means the
control's intent (config history being captured) is not being met.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "AWS Config Recorder Is Enabled And Not In Failure State Or Disabled"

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


def evaluate_recorder(recorder_name, status_map):
    """
    Returns (status, evidence) for a single configuration recorder, given
    its matching entry from describe_configuration_recorder_status.
    """
    status_entry = status_map.get(recorder_name)

    if status_entry is None:
        return "SKIPPED", "No matching status entry found for this recorder - could not determine recording state"

    recording = status_entry.get("recording", False)
    last_status = status_entry.get("lastStatus", "UNKNOWN")
    last_error_code = status_entry.get("lastErrorCode", "")
    last_error_message = status_entry.get("lastErrorMessage", "")

    if not recording:
        return "NON_COMPLIANT", "Recorder exists but is NOT recording (recording=False) - effectively disabled"

    if last_status == "FAILURE":
        err = f" ({last_error_code}: {last_error_message})" if last_error_code else ""
        return "NON_COMPLIANT", f"Recorder is recording but last delivery status is FAILURE{err}"

    if last_status == "SUCCESS":
        return "COMPLIANT", "Recorder is actively recording and last status is SUCCESS"

    # PENDING or any other transient status - not a clean pass/fail yet
    return "SKIPPED", f"Recorder is recording but last status is '{last_status}' (not yet SUCCESS or FAILURE)"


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
                "Region": region, "RecorderName": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List configuration recorders (no pagination on this API)
        try:
            recorders = client.describe_configuration_recorders().get("ConfigurationRecorders", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "RecorderName": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not describe configuration recorders - {classify_error(e)}",
            })
            continue

        total_checked += 1

        if not recorders:
            non_compliant += 1
            results.append({
                "Region": region, "RecorderName": "N/A",
                "Status": "NON_COMPLIANT",
                "Evidence": "No AWS Config recorder exists in this region - Config is not enabled",
            })
            continue

        # 2. Get recorder status for all recorders in this region
        try:
            statuses = client.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
            status_map = {s.get("name"): s for s in statuses}
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "RecorderName": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not describe recorder status - {classify_error(e)}",
            })
            continue

        # Most accounts have exactly one recorder per region, but handle
        # multiple defensively. Only the first recorder counts toward
        # total_checked above; remaining ones (rare) are added below.
        for idx, recorder in enumerate(recorders):
            recorder_name = recorder.get("name", "default")
            if idx > 0:
                total_checked += 1

            status, evidence = evaluate_recorder(recorder_name, status_map)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "RecorderName": recorder_name,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"config_recorder_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "RecorderName", "Status", "Evidence"]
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