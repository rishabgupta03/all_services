#!/usr/bin/env python3
"""
Control: EC2 managed instance is compliant with Systems Manager patching
requirements.

Checks every SSM-managed EC2 instance in every enabled region and verifies
that its Patch compliance status (as evaluated by SSM Patch Manager) is
COMPLIANT.

NEW: pass --scan-missing to automatically trigger an AWS-RunPatchBaseline
Scan (via ssm:SendCommand) against any managed instance that has no patch
compliance data yet, wait for the scan to finish, then re-check compliance
for that instance before finalizing results. This is what actually fixes
"NoComplianceData" skips -- no tool can report compliance that Patch
Manager has never generated, so this closes that gap instead of just
flagging it.

Required IAM permissions (in addition to sts:AssumeRole on the target role):
    ssm:DescribeInstanceInformation
    ssm:ListResourceComplianceSummaries
    ssm:SendCommand              (only needed with --scan-missing)
    ssm:ListCommandInvocations   (only needed with --scan-missing)
The AWS managed policy AmazonSSMFullAccess covers all of these; if you want
read-only plus scan-trigger only, AmazonSSMReadOnlyAccess + a custom
sts:SendCommand/ListCommandInvocations statement works too.
"""

import boto3
import argparse
import csv
import time
from collections import Counter
from datetime import datetime, timezone
from tqdm import tqdm
from botocore.exceptions import ClientError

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
            aws_session_token=creds["SessionToken"]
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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


def get_managed_instance_ids(ssm):
    """Returns all instance IDs currently registered as SSM-managed."""
    paginator = ssm.get_paginator("describe_instance_information")
    instance_ids = []
    for page in paginator.paginate():
        for info in page.get("InstanceInformationList", []):
            instance_ids.append(info.get("InstanceId"))
    return instance_ids


def get_patch_compliance_by_instance(ssm):
    """Returns {instance_id: compliance_summary_item} for Patch compliance type."""
    paginator = ssm.get_paginator("list_resource_compliance_summaries")
    by_instance = {}
    for page in paginator.paginate(
        Filters=[{"Key": "ComplianceType", "Values": ["Patch"], "Type": "EQUAL"}]
    ):
        for item in page.get("ResourceComplianceSummaryItems", []):
            if item.get("ResourceType") == "ManagedInstance":
                by_instance[item.get("ResourceId")] = item
    return by_instance


def trigger_patch_scan(ssm, instance_ids, wait_timeout=600, poll_interval=15):
    """
    Sends AWS-RunPatchBaseline with Operation=Scan against the given
    instance IDs and blocks until the command finishes on all of them
    (or wait_timeout seconds elapse). Returns True if it completed,
    False if it timed out or errored while sending.
    """
    if not instance_ids:
        return True

    try:
        resp = ssm.send_command(
            InstanceIds=instance_ids,
            DocumentName="AWS-RunPatchBaseline",
            Parameters={"Operation": ["Scan"]},
        )
    except ClientError:
        return False

    command_id = resp["Command"]["CommandId"]
    elapsed = 0
    terminal_statuses = {"Success", "Failed", "Cancelled", "TimedOut"}

    while elapsed < wait_timeout:
        time.sleep(poll_interval)
        elapsed += poll_interval
        try:
            invocations = ssm.list_command_invocations(CommandId=command_id)["CommandInvocations"]
        except ClientError:
            continue

        if len(invocations) < len(instance_ids):
            continue

        if all(inv["Status"] in terminal_statuses for inv in invocations):
            return True

    return False


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, scan_missing=False, scan_timeout=600):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0
    skip_reason_counts = Counter()
    scans_triggered = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ssm = session.client("ssm", region_name=region)
            managed_instance_ids = get_managed_instance_ids(ssm)
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            skip_reason_counts[code] += 1
            results.append({
                "Region": region,
                "InstanceId": "N/A",
                "InstanceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"describe_instance_information failed: {evidence}"
            })
            continue

        if not managed_instance_ids:
            continue

        try:
            compliance_by_instance = get_patch_compliance_by_instance(ssm)
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += len(managed_instance_ids)
            skip_reason_counts[code] += len(managed_instance_ids)
            for instance_id in managed_instance_ids:
                results.append({
                    "Region": region,
                    "InstanceId": instance_id,
                    "InstanceArn": f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}",
                    "Status": "SKIPPED",
                    "Evidence": f"Could not retrieve patch compliance summaries: {evidence}"
                })
            continue

        if scan_missing:
            missing_ids = [i for i in managed_instance_ids if i not in compliance_by_instance]
            if missing_ids:
                tqdm.write(f"  [{region}] Triggering patch scan for {len(missing_ids)} instance(s) with no compliance data...")
                completed = trigger_patch_scan(ssm, missing_ids, wait_timeout=scan_timeout)
                if completed:
                    scans_triggered += len(missing_ids)
                    try:
                        compliance_by_instance = get_patch_compliance_by_instance(ssm)
                    except ClientError:
                        pass
                else:
                    tqdm.write(f"  [{region}] Scan did not complete within {scan_timeout}s or failed to send; will report as skipped")

        for instance_id in managed_instance_ids:
            instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
            summary = compliance_by_instance.get(instance_id)

            if summary is None:
                skipped += 1
                reason = "NoComplianceData" if not scan_missing else "NoComplianceDataAfterScan"
                skip_reason_counts[reason] += 1
                evidence = (
                    "No patch compliance data available yet (scan may not have run)"
                    if not scan_missing else
                    "Scan was triggered but compliance data still unavailable "
                    "(instance may be unreachable, offline, or scan failed)"
                )
                results.append({
                    "Region": region,
                    "InstanceId": instance_id,
                    "InstanceArn": instance_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            total_checked += 1
            compliance_status = summary.get("Status", "UNKNOWN")
            compliant_count = summary.get("CompliantSummary", {}).get("CompliantCount", 0)
            non_compliant_count = summary.get("NonCompliantSummary", {}).get("NonCompliantCount", 0)

            if compliance_status == "COMPLIANT":
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Patch compliant ({compliant_count} compliant patch item(s))"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = (
                    f"Patch non-compliant ({non_compliant_count} non-compliant patch item(s), "
                    f"{compliant_count} compliant)"
                )

            results.append({
                "Region": region,
                "InstanceId": instance_id,
                "InstanceArn": instance_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, skip_reason_counts, scans_triggered


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    filename = f"ssm_patch_compliance_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "InstanceId", "InstanceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "InstanceId": row["InstanceId"],
                "InstanceArn": row["InstanceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check EC2 managed instances are compliant with Systems Manager patching requirements."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    parser.add_argument(
        "--scan-missing", action="store_true",
        help="Trigger an AWS-RunPatchBaseline Scan (Operation=Scan) for any managed "
             "instance with no existing compliance data, wait for it to finish, then "
             "re-check compliance before reporting. Requires ssm:SendCommand and "
             "ssm:ListCommandInvocations in addition to the read-only permissions."
    )
    parser.add_argument(
        "--scan-timeout", type=int, default=600,
        help="Max seconds to wait per region for triggered scans to complete (default: 600)"
    )
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "SSM - EC2 Managed Instance Is Patch Compliant"

    (results, total_checked, compliant, non_compliant, skipped,
     skip_reason_counts, scans_triggered) = check_control(
        session, scan_missing=args.scan_missing, scan_timeout=args.scan_timeout
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    if args.scan_missing:
        print(f"Scans Triggered : {scans_triggered}")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")

    if skip_reason_counts:
        print("----------------------------------------------------")
        print("Skip Reason Breakdown:")
        for reason, count in skip_reason_counts.most_common():
            print(f"    {reason:30s} : {count}")
        if "AccessDenied" in skip_reason_counts:
            print("\n  -> AccessDenied means the assumed role is missing SSM permissions.")
            print("     Grant at minimum: ssm:DescribeInstanceInformation,")
            print("     ssm:ListResourceComplianceSummaries (add ssm:SendCommand and")
            print("     ssm:ListCommandInvocations if using --scan-missing).")
        if "NoComplianceData" in skip_reason_counts:
            print("\n  -> NoComplianceData means Patch Manager has never scanned these")
            print("     instances. Re-run with --scan-missing to trigger a scan")
            print("     automatically, or run one manually via Run Command / AWS-RunPatchBaseline.")
        if "NoComplianceDataAfterScan" in skip_reason_counts:
            print("\n  -> A scan was triggered but some instances still show no data.")
            print("     Check those instances' SSM agent status and connectivity --")
            print("     they may be offline, unreachable, or the scan itself failed.")
    print("====================================================\n")


if __name__ == "__main__":
    main()
