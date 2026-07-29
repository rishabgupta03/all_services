#!/usr/bin/env python3
"""
Check ID : ecs_task_definitions_host_networking_mode_users
Title    : Amazon ECS task definition does not use host network mode, or
           non-privileged containers specify a non-root user

Compliant when:
  - networkMode != "host"  (host networking not used at all), OR
  - networkMode == "host" AND every non-privileged container explicitly
    sets a "user" that is not root / 0 / empty.
Privileged containers are exempt from the user check (privileged is a
separate, dedicated control).
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_NAME = "ecs_task_definitions_host_networking_mode_users"
CONTROL_TITLE = "Amazon ECS task definition does not use host network mode, or non-privileged containers specify a non-root user"

ROOT_USER_VALUES = {"", "root", "0", "0:0", "root:root"}


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")["Credentials"]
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
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("ExpiredToken", "InvalidClientTokenId", "AuthFailure"):
        return f"Auth issue ({code})"
    if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    if code in ("OptInRequired", "UnsupportedOperationException"):
        return f"Region/feature not available ({code})"
    return f"AWS error ({code})"


def list_active_task_def_arns(ecs):
    arns = []
    paginator = ecs.get_paginator("list_task_definitions")
    for page in paginator.paginate(status="ACTIVE"):
        arns.extend(page.get("taskDefinitionArns", []))
    return arns


def is_root_user(user_value):
    return (user_value or "").strip().lower() in ROOT_USER_VALUES


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ecs = session.client("ecs", region_name=region)
            td_arns = list_active_task_def_arns(ecs)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Could not list task definitions: {classify_error(e)}",
            })
            continue

        for td_arn in tqdm(td_arns, desc=f"{region}", leave=False):
            total_checked += 1
            try:
                td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": td_arn, "ResourceArn": td_arn,
                    "Status": "SKIPPED", "Evidence": f"Could not describe task definition: {classify_error(e)}",
                })
                continue

            network_mode = (td.get("networkMode") or "bridge").lower()
            resource_id = f'{td.get("family")}:{td.get("revision")}'

            if network_mode != "host":
                compliant += 1
                status = "COMPLIANT"
                evidence = f"networkMode is '{network_mode}', host network mode not used"
            else:
                offending = [
                    c.get("name") for c in td.get("containerDefinitions", [])
                    if not c.get("privileged", False) and is_root_user(c.get("user"))
                ]
                if offending:
                    non_compliant += 1
                    status = "NON_COMPLIANT"
                    evidence = (
                        "networkMode is 'host' and non-privileged container(s) run as root/undefined user: "
                        + ", ".join(offending)
                    )
                else:
                    compliant += 1
                    status = "COMPLIANT"
                    evidence = "networkMode is 'host' but all non-privileged containers specify a non-root user"

            results.append({
                "Region": region, "ResourceId": resource_id, "ResourceArn": td_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"{CONTROL_NAME}_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"])
        writer.writeheader()
        for r in results:
            writer.writerow({"Account": account_id, **r})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"ERROR: Could not authenticate - {e}")
        sys.exit(1)

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL       : {CONTROL_NAME}")
    print(f"ACCOUNT       : {account_id}")
    print("=" * 60)
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Generated : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
