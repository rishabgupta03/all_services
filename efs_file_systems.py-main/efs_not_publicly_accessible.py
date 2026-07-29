#!/usr/bin/env python3
"""
Control     : EFS file system policy should not allow access to any client
              within the VPC.
Service     : Amazon EFS
Logic       : By default, an EFS file system with NO resource policy attached
              can be mounted by any client that has network access to a
              mount target -- IAM identity is not checked at all. A file
              system policy is the only way to enforce that mounting/access
              requires a specific IAM principal rather than just VPC network
              reachability.

              For every EFS file system in every enabled region:
                - No policy attached (PolicyNotFound)
                    -> NON_COMPLIANT (any client in the VPC can connect)
                - Policy attached but contains an Allow statement with
                  Principal "*" (or {"AWS": "*"}) and NO restrictive
                  Condition
                    -> NON_COMPLIANT (policy still permits any client)
                - Policy attached and all wildcard-principal statements are
                  scoped down by a Condition (or there is no wildcard
                  Allow statement at all)
                    -> COMPLIANT

NOTE FOR REVIEWER: evaluating an IAM-style policy document fully (variable
conditions, NotPrincipal, nested operators, etc.) is open-ended. The check
below covers the common real-world case -- an unrestricted "Allow Principal:
*" statement -- which is the literal condition this control is named for.
If your org has a specific baseline policy template, the comparison can be
tightened against that exact template instead.
"""

import argparse
import csv
import json
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "EFS - File System Policy Restricts Access (No Open VPC Client Access)"


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.client("sts")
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
    """Turn a ClientError into one short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown") if hasattr(e, "response") else "Unknown"
    friendly = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "FileSystemNotFound": "File system no longer exists (deleted mid-scan)",
        "ThrottlingException": "Throttled by AWS API",
        "Throttling": "Throttled by AWS API",
        "MalformedPolicyDocumentException": "File system policy could not be parsed",
    }
    return friendly.get(code, f"AWS error: {code}")


def policy_allows_any_client(policy_json):
    """
    True if the policy has an Allow statement with a wildcard Principal
    ("*" or {"AWS": "*"}) and no Condition narrowing it down -- meaning any
    client that can reach the file system over the network is permitted,
    independent of IAM identity.
    """
    for stmt in policy_json.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        is_wildcard = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")
        if is_wildcard and not stmt.get("Condition"):
            return True
    return False


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            efs = session.client("efs", region_name=region)
            fs_pages = efs.get_paginator("describe_file_systems").paginate()
            file_systems = [fs for page in fs_pages for fs in page.get("FileSystems", [])]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            reason = classify_error(e) if isinstance(e, ClientError) else "Region endpoint not reachable"
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue

        for fs in tqdm(file_systems, desc=f"  {region}", leave=False):
            total_checked += 1
            fs_id = fs.get("FileSystemId", "N/A")
            fs_arn = fs.get("FileSystemArn", "N/A")

            try:
                policy_resp = efs.describe_file_system_policy(FileSystemId=fs_id)
                policy_json = json.loads(policy_resp.get("Policy", "{}"))

                if policy_allows_any_client(policy_json):
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = (
                        "File system policy contains an unrestricted Allow statement "
                        "(Principal '*' with no Condition), permitting access from any "
                        "client within the VPC."
                    )
                else:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = "File system policy restricts access to specific principals/conditions."

            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "")
                if code == "PolicyNotFound":
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = (
                        "No file system policy attached; by default any client within the "
                        "VPC that can reach a mount target can access this file system "
                        "without IAM restriction."
                    )
                else:
                    status = "SKIPPED"
                    skipped += 1
                    total_checked -= 1
                    evidence = classify_error(e)

            except (json.JSONDecodeError, TypeError):
                status = "SKIPPED"
                skipped += 1
                total_checked -= 1
                evidence = "File system policy could not be parsed as JSON."

            results.append({
                "Region": region, "ResourceId": fs_id, "ResourceArn": fs_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"EFS_FileSystemPolicy_NoOpenVPCAccess_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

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
    parser = argparse.ArgumentParser(
        description="Audit EFS file system policies for unrestricted VPC client access."
    )
    parser.add_argument("-R", "--role-arn", default=None, help="IAM role ARN to assume")
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control          : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")


if __name__ == "__main__":
    main()