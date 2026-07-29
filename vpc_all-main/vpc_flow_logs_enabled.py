#!/usr/bin/env python3
"""
Control : VPC flow logs are enabled

Logic   :
  For every VPC in every enabled region, at least one flow log must
  exist with FlowLogStatus = "ACTIVE".

  At least one ACTIVE flow log for the VPC → COMPLIANT   ✅
  No flow logs at all                       → NON_COMPLIANT ❌
  Flow logs exist but ALL have errors/
    non-ACTIVE status                       → NON_COMPLIANT ❌

  LogDestinationType values (all valid):
    cloud-watch-logs → logs go to CloudWatch Logs
    s3               → logs go to S3 bucket
    kinesis-data-firehose → logs go to Kinesis Firehose

  TrafficType values (all valid for this control):
    ALL    → captures all traffic
    ACCEPT → captures only accepted traffic
    REJECT → captures only rejected traffic

  Note: Default VPC is also checked — if default VPC has no flow
  logs it is NON_COMPLIANT. Evidence notes if it is the default VPC.

  API flow (two-step):
    Step 1: describe_vpcs (paginated)
            → VpcId, IsDefault, CidrBlock, Name tag per VPC
    Step 2: describe_flow_logs filtered by resource-id = vpc_id
            → FlowLogStatus, LogDestinationType, TrafficType per flow log

  VPC ARN: arn:aws:ec2:{region}:{account}:vpc/{vpc-id}
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "VPC flow logs are enabled"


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
def list_all_vpcs(client):
    """Paginate describe_vpcs and return all VPC dicts."""
    vpcs      = []
    paginator = client.get_paginator("describe_vpcs")
    for page in paginator.paginate():
        vpcs.extend(page.get("Vpcs", []))
    return vpcs


def get_vpc_name(tags):
    """Extract Name tag value from VPC tags."""
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


def get_flow_logs_for_vpc(client, vpc_id):
    """
    Get all flow logs for a specific VPC using resource-id filter.
    Paginates via NextToken.
    Returns list of flow log dicts.
    """
    flow_logs = []
    kwargs    = {
        "Filters": [{
            "Name":   "resource-id",
            "Values": [vpc_id],
        }]
    }
    while True:
        resp = client.describe_flow_logs(**kwargs)
        flow_logs.extend(resp.get("FlowLogs", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
        kwargs["NextToken"] = next_token
    return flow_logs


def evaluate_flow_logs(flow_logs, vpc_id, vpc_name, is_default,
                       vpc_cidr, region):
    """
    Returns (status, evidence, active_count, total_count,
             destinations, traffic_types).
    """
    total_count  = len(flow_logs)
    vpc_label    = (
        f"'{vpc_name}' ({vpc_id})"
        if vpc_name else f"'{vpc_id}'"
    )
    default_note = " [DEFAULT VPC]" if is_default else ""

    if not flow_logs:
        return (
            "NON_COMPLIANT",
            f"VPC {vpc_label}{default_note} "
            f"(region: {region}, CIDR: {vpc_cidr}) has NO flow logs "
            "configured. Enable VPC Flow Logs to capture IP traffic "
            "information for security monitoring, compliance, and "
            "network troubleshooting.",
            0, 0, "NONE", "NONE",
        )

    active_logs  = [f for f in flow_logs
                    if f.get("FlowLogStatus") == "ACTIVE"]
    active_count = len(active_logs)

    # Collect destination types and traffic types from active logs
    destinations  = list({
        f.get("LogDestinationType", "unknown")
        for f in active_logs
    }) if active_logs else []
    traffic_types = list({
        f.get("TrafficType", "unknown")
        for f in active_logs
    }) if active_logs else []

    dest_str    = ", ".join(destinations) if destinations else "N/A"
    traffic_str = ", ".join(traffic_types) if traffic_types else "N/A"

    if active_count >= 1:
        return (
            "COMPLIANT",
            f"VPC {vpc_label}{default_note} "
            f"(region: {region}, CIDR: {vpc_cidr}) has "
            f"{active_count} ACTIVE flow log(s) out of {total_count} "
            f"total. Destination(s): {dest_str}. "
            f"Traffic type(s): {traffic_str}.",
            active_count, total_count, dest_str, traffic_str,
        )

    # Flow logs exist but none are ACTIVE
    error_info = "; ".join(
        f"{f.get('FlowLogId','?')}={f.get('FlowLogStatus','?')}"
        f"({f.get('DeliverLogsErrorMessage','no error msg')})"
        for f in flow_logs
    )
    return (
        "NON_COMPLIANT",
        f"VPC {vpc_label}{default_note} "
        f"(region: {region}, CIDR: {vpc_cidr}) has {total_count} "
        "flow log(s) but NONE are ACTIVE: "
        f"{error_info}. "
        "Fix or recreate the flow logs to resume traffic capture.",
        0, total_count, "ERROR", "N/A",
    )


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
            client = session.client("ec2", region_name=region)
            vpcs   = list_all_vpcs(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not vpcs:
            continue

        for vpc in tqdm(vpcs, desc=f"  {region}", leave=False):
            vpc_id     = vpc.get("VpcId", "N/A")
            vpc_cidr   = vpc.get("CidrBlock", "N/A")
            is_default = vpc.get("IsDefault", False)
            vpc_name   = get_vpc_name(vpc.get("Tags", []))
            vpc_arn    = (
                f"arn:aws:ec2:{region}:{account_id}:vpc/{vpc_id}"
            )

            # ── Get flow logs for this VPC ─────────────────────────────
            try:
                flow_logs = get_flow_logs_for_vpc(client, vpc_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, vpc_id, vpc_arn,
                    vpc_name, vpc_cidr, str(is_default),
                    "N/A", "N/A", "SKIPPED",
                    f"describe_flow_logs failed: {code}",
                ))
                continue

            status, evidence, active_count, total_count, \
                dest_str, traffic_str = evaluate_flow_logs(
                    flow_logs, vpc_id, vpc_name,
                    is_default, vpc_cidr, region)

            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append(_row(
                account_id, region, vpc_id, vpc_arn,
                vpc_name, vpc_cidr, str(is_default),
                f"{active_count}/{total_count}",
                dest_str, status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, vpc_id, vpc_arn,
         vpc_name, vpc_cidr, is_default,
         flow_log_summary, log_destination,
         status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "VpcId":            vpc_id,
        "ResourceArn":      vpc_arn,
        "VpcName":          vpc_name,
        "CidrBlock":        vpc_cidr,
        "IsDefault":        is_default,
        "FlowLogSummary":   flow_log_summary,
        "LogDestination":   log_destination,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"vpc_flow_logs_enabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "VpcId", "ResourceArn",
        "VpcName", "CidrBlock", "IsDefault",
        "FlowLogSummary", "LogDestination",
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
        description="Check: VPC flow logs are enabled"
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