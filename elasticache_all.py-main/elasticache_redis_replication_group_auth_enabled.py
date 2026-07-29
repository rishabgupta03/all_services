#!/usr/bin/env python3
"""
Control      : ElastiCache (Redis OSS) Replication Group running engine version < 6.0
               has Redis AUTH enabled (AuthTokenEnabled + TransitEncryptionEnabled)
Scope        : Replication Groups (all versions evaluated; <6.0 flagged distinctly in evidence)
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
import re
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = "ElastiCache Redis Replication Group (Engine <6.0) - AUTH Enabled"
VERSION_THRESHOLD = (6, 0)

# ==================================================
# AUTH (session)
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
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    if isinstance(e, EndpointConnectionError):
        return f"RegionUnavailable: {str(e)}"
    return f"Error: {str(e)}"


def is_redis_engine(engine):
    return (engine or "").lower() == "redis"


def parse_major_minor(version_str):
    """Parse 'EngineVersion' strings like '5.0.6', '6.2', '7.1' -> (major, minor) tuple.
    Returns None if unparseable."""
    match = re.match(r"^(\d+)\.(\d+)", version_str or "")
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def is_below_threshold(version_str):
    parsed = parse_major_minor(version_str)
    if parsed is None:
        return None  # unknown/unparseable
    return parsed < VERSION_THRESHOLD


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_replication_group(rg, region, account_id):
    if not is_redis_engine(rg.get("Engine", "")):
        return None

    rg_id = rg.get("ReplicationGroupId", "N/A")
    arn = rg.get("ARN", f"arn:aws:elasticache:{region}:{account_id}:replicationgroup:{rg_id}")
    engine_version = rg.get("EngineVersion", "Unknown")

    below_6 = is_below_threshold(engine_version)
    version_tag = "engine <6.0" if below_6 else ("engine >=6.0" if below_6 is False else "engine version unparseable")

    auth_token_enabled = rg.get("AuthTokenEnabled", False)
    transit_encryption_enabled = rg.get("TransitEncryptionEnabled", False)

    auth_ok = bool(auth_token_enabled and transit_encryption_enabled)

    if auth_ok:
        status = "COMPLIANT"
        evidence = (
            f"[{version_tag}, v{engine_version}] AUTH token enabled with transit "
            f"encryption enabled"
        )
    else:
        status = "NON_COMPLIANT"
        missing = []
        if not auth_token_enabled:
            missing.append("AuthToken not enabled")
        if not transit_encryption_enabled:
            missing.append("TransitEncryption not enabled (required for AUTH on Redis <6.0)")
        evidence = f"[{version_tag}, v{engine_version}] " + "; ".join(missing)

    return {
        "Region": region, "ResourceType": "ReplicationGroup", "ResourceId": rg_id,
        "ResourceArn": arn, "Status": status, "Evidence": evidence
    }


def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("elasticache", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "N/A", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        try:
            paginator = client.get_paginator("describe_replication_groups")
            for page in paginator.paginate():
                for rg in page.get("ReplicationGroups", []):
                    row = evaluate_replication_group(rg, region, account_id)
                    if row is None:
                        continue
                    total_checked += 1
                    if row["Status"] == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                    results.append(row)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "ReplicationGroup", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"elasticache_redis_auth_pre6_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"]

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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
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