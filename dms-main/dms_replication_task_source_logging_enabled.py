#!/usr/bin/env python3
"""
Control : dms_replication_task_source_logging_enabled
Title   : DMS replication task has logging enabled and SOURCE_CAPTURE and
          SOURCE_UNLOAD components set to at least Default severity
Service : AWS DMS (Replication Tasks)
Logic   : Parse the task's ReplicationTaskSettings JSON. NON_COMPLIANT
          unless task-level logging is enabled AND both the
          SOURCE_CAPTURE and SOURCE_UNLOAD log components are present
          with a severity of at least LOGGER_SEVERITY_DEFAULT (DEFAULT,
          DEBUG, or DETAILED_DEBUG all satisfy "at least default").
"""

import argparse
import csv
import json
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "dms_replication_task_source_logging_enabled"
REQUIRED_COMPONENTS = ("SOURCE_CAPTURE", "SOURCE_UNLOAD")

# Severity verbosity ranking - higher rank = more verbose/detailed logging.
SEVERITY_RANK = {
    "LOGGER_SEVERITY_ERROR": 0,
    "LOGGER_SEVERITY_WARNING": 1,
    "LOGGER_SEVERITY_INFO": 2,
    "LOGGER_SEVERITY_DEFAULT": 3,
    "LOGGER_SEVERITY_DEBUG": 4,
    "LOGGER_SEVERITY_DETAILED_DEBUG": 5,
}
MIN_RANK = SEVERITY_RANK["LOGGER_SEVERITY_DEFAULT"]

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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    code = e.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
        return f"Auth error ({code})"
    if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    return f"Error: {code}"


def add_row(results, account_id, region, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_replication_tasks(client):
    tasks, marker = [], None
    while True:
        kwargs = {"Marker": marker} if marker else {}
        resp = client.describe_replication_tasks(**kwargs)
        tasks.extend(resp.get("ReplicationTasks", []))
        marker = resp.get("Marker")
        if not marker:
            break
    return tasks


def evaluate_required_components(task_settings, required_components):
    """
    Returns (ok: bool, evidence: str) checking task-level logging plus
    per-component severity for the given required component names.
    """
    logging_cfg = task_settings.get("Logging", {}) or {}

    if not logging_cfg.get("EnableLogging", False):
        return False, "Task-level logging (EnableLogging) is not enabled"

    components_by_id = {
        c.get("Id"): c.get("Severity") for c in logging_cfg.get("LogComponents", [])
    }

    problems = []
    for comp in required_components:
        severity = components_by_id.get(comp)
        if severity is None:
            problems.append(f"{comp} component not configured")
        elif SEVERITY_RANK.get(severity, -1) < MIN_RANK:
            problems.append(f"{comp} severity is '{severity}' (below Default)")

    if problems:
        return False, "; ".join(problems)
    return True, f"{' and '.join(required_components)} logging enabled at Default severity or higher"


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("dms", region_name=region)
            tasks = list_replication_tasks(client)
        except ClientError as e:
            skipped += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue

        for task in tasks:
            task_id = task["ReplicationTaskIdentifier"]
            arn = task["ReplicationTaskArn"]
            total_checked += 1

            try:
                settings = json.loads(task.get("ReplicationTaskSettings", "{}"))
                ok, evidence = evaluate_required_components(settings, REQUIRED_COMPONENTS)

                if ok:
                    status = "COMPLIANT"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1

            except (json.JSONDecodeError, TypeError):
                total_checked -= 1
                skipped += 1
                status, evidence = "SKIPPED", "Could not parse ReplicationTaskSettings JSON"

            add_row(results, account_id, region, task_id, arn, status, evidence)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
