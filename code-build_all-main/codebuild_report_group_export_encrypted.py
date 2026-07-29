#!/usr/bin/env python3
"""
Control     : CodeBuild report group exports to S3 are encrypted at rest
Description : For every enabled region, checks each CodeBuild report group
              whose export config type is S3. A report group is compliant
              only if its S3 destination has encryptionDisabled set to
              False (or absent - AWS defaults to encrypted). If
              encryptionDisabled is True, test/coverage results are written
              to S3 without encryption at rest.

              Scope:
              - Report groups with exportConfigType NO_EXPORT have no S3
                destination - out of scope, written to CSV as SKIPPED but
                not counted in total_checked.
              - Only S3 export type report groups are evaluated.

              API efficiency: batch_get_report_groups accepts up to 100
              ARNs per call - same batching pattern as the other CodeBuild
              scripts in this suite.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Report Group Exports To S3 Are Encrypted At Rest"
BATCH_SIZE = 100


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None) -> Session:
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


def get_account_id(session: Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session: Session) -> list:
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session: Session, service_name: str) -> list:
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e: Exception, action: str = "") -> str:
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Client/connection error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_report_group_arns(codebuild_client) -> list:
    """Paginate list_report_groups - returns ARNs only."""
    paginator = codebuild_client.get_paginator("list_report_groups")
    arns = []
    for page in paginator.paginate():
        arns.extend(page.get("reportGroups", []))
    return arns


def get_report_groups_in_batches(codebuild_client, arns: list) -> list:
    """
    batch_get_report_groups accepts up to 100 ARNs per call.
    Returns flat list of report group detail dicts across all batches.
    """
    report_groups = []
    for i in range(0, len(arns), BATCH_SIZE):
        batch = arns[i: i + BATCH_SIZE]
        response = codebuild_client.batch_get_report_groups(reportGroupArns=batch)
        report_groups.extend(response.get("reportGroups", []))
    return report_groups


def evaluate_report_group(report_group: dict):
    """
    Returns (in_scope: bool, status: str, evidence: str).

    in_scope=False means the report group has no S3 export - written to
    CSV as SKIPPED but not counted in total_checked.
    """
    export_config = report_group.get("exportConfig") or {}
    export_type = export_config.get("exportConfigType", "NO_EXPORT")

    if export_type != "S3":
        return (
            False,
            "SKIPPED",
            f"Export type is '{export_type}' - no S3 destination, out of scope for this control",
        )

    s3_destination = export_config.get("s3Destination") or {}
    encryption_disabled = s3_destination.get("encryptionDisabled", False)
    bucket = s3_destination.get("bucket", "unknown")
    encryption_key = s3_destination.get("encryptionKey")

    if encryption_disabled:
        return (
            True,
            "NON_COMPLIANT",
            f"S3 export to bucket '{bucket}' has encryptionDisabled=true - "
            "test/coverage results are written to S3 without encryption at rest",
        )

    key_detail = f"KMS key: {encryption_key}" if encryption_key else "AWS managed encryption"
    return (
        True,
        "COMPLIANT",
        f"S3 export to bucket '{bucket}' is encrypted at rest ({key_detail})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    regions = get_service_regions(session, "codebuild")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            codebuild = session.client("codebuild", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            report_group_arns = list_report_group_arns(codebuild)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "codebuild:ListReportGroups"),
            })
            continue

        if not report_group_arns:
            continue

        try:
            report_groups = get_report_groups_in_batches(codebuild, report_group_arns)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "codebuild:BatchGetReportGroups"),
            })
            continue

        for report_group in report_groups:
            rg_name = report_group.get("name", "N/A")
            rg_arn = report_group.get("arn") or (
                f"arn:aws:codebuild:{region}:{account_id}:report-group/{rg_name}"
            )

            in_scope, status, evidence = evaluate_report_group(report_group)

            if in_scope:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1
            # out-of-scope (NO_EXPORT) still written to CSV for completeness

            results.append({
                "Region": region, "ResourceId": rg_name, "ResourceArn": rg_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"codebuild_report_group_s3_encryption_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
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
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO S3-EXPORTING REPORT GROUPS FOUND IN ANY REGION"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (S3 export report groups only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()