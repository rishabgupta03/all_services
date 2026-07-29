#!/usr/bin/env python3
"""
Control     : ElastiCache (Redis) - In-Transit Encryption Enabled
Service     : ElastiCache
Scope       : Regional (scans all enabled regions)
Resource    : Replication Groups (covers both Cluster Mode Enabled / Disabled,
              since TransitEncryptionEnabled is a replication-group-level
              attribute in both modes)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "ElastiCache Redis - In-Transit Encryption Enabled"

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
def classify_error(e):
    """
    Map a ClientError / connection error to a short, human-readable
    skip-reason. Keeps error handling centralized instead of repeating
    if/elif blocks everywhere.
    """
    if isinstance(e, EndpointConnectionError):
        return "Region endpoint unreachable"

    code = e.response.get("Error", {}).get("Code", "Unknown")

    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "AuthFailure": "Authentication failure",
        "InvalidClientTokenId": "Invalid/expired credentials",
        "OptInRequired": "Region not opted in",
        "Throttling": "API throttled - rate limit exceeded",
        "RequestLimitExceeded": "API throttled - rate limit exceeded",
        "ReplicationGroupNotFoundFault": "Replication group not found (possibly deleted mid-scan)",
    }
    return reasons.get(code, f"AWS error - {code}")


def build_evidence(rg):
    """
    Build a clear, human-readable evidence string for a replication group.
    Notes AuthToken/RBAC posture as supporting context (not a separate
    pass/fail condition).
    """
    transit_enabled = rg.get("TransitEncryptionEnabled", False)
    auth_token_enabled = rg.get("AuthTokenEnabled", False)
    at_rest_enabled = rg.get("AtRestEncryptionEnabled", False)

    if transit_enabled:
        evidence = "TransitEncryptionEnabled=True (in-transit encryption is active)"
    else:
        evidence = "TransitEncryptionEnabled=False (data in transit is not encrypted)"

    evidence += f"; AuthTokenEnabled={auth_token_enabled}"
    evidence += f"; AtRestEncryptionEnabled={at_rest_enabled}"

    if transit_enabled and not auth_token_enabled:
        evidence += " [Note: in-transit encryption on without an AUTH token is a weaker posture]"

    return evidence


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
            client = session.client("elasticache", region_name=region)
            paginator = client.get_paginator("describe_replication_groups")
            pages = list(paginator.paginate())
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Region-level skip - {classify_error(e)}"
            })
            continue

        for page in pages:
            for rg in page.get("ReplicationGroups", []):
                total_checked += 1
                rg_id = rg.get("ReplicationGroupId", "N/A")
                rg_arn = rg.get("ARN", f"arn:aws:elasticache:{region}:{account_id}:replicationgroup:{rg_id}")

                try:
                    status_field = rg.get("Status", "unknown")

                    # Resources mid-create/delete don't reliably expose
                    # encryption attributes yet - skip cleanly instead of
                    # guessing.
                    if status_field not in ("available", "modifying", "snapshotting"):
                        skipped += 1
                        results.append({
                            "Region": region,
                            "ResourceId": rg_id,
                            "ResourceArn": rg_arn,
                            "Status": "SKIPPED",
                            "Evidence": f"Replication group in '{status_field}' state - encryption attributes not reliably available"
                        })
                        continue

                    evidence = build_evidence(rg)

                    if rg.get("TransitEncryptionEnabled", False):
                        result_status = "COMPLIANT"
                        compliant += 1
                    else:
                        result_status = "NON_COMPLIANT"
                        non_compliant += 1

                    results.append({
                        "Region": region,
                        "ResourceId": rg_id,
                        "ResourceArn": rg_arn,
                        "Status": result_status,
                        "Evidence": evidence
                    })

                except (ClientError, EndpointConnectionError) as e:
                    skipped += 1
                    results.append({
                        "Region": region,
                        "ResourceId": rg_id,
                        "ResourceArn": rg_arn,
                        "Status": "SKIPPED",
                        "Evidence": classify_error(e)
                    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"elasticache_intransit_encryption_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="ElastiCache Redis - In-Transit Encryption Control Audit")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    csv_file = write_csv(results, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()