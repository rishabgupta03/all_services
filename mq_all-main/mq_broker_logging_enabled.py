#!/usr/bin/env python3
"""
Control     : Amazon MQ broker is not publicly accessible
Description : For every enabled region, lists all Amazon MQ brokers
              (both ActiveMQ and RabbitMQ) and checks the
              PubliclyAccessible flag on each one via describe_broker.

              PubliclyAccessible = False → COMPLIANT
              PubliclyAccessible = True  → NON_COMPLIANT

              A publicly accessible broker exposes its endpoints on the
              internet, bypassing VPC network controls entirely.

              Note: PubliclyAccessible is not returned by list_brokers -
              this script makes one describe_broker call per broker.
              Call volume scales with total broker count.

              Note: Amazon MQ uses a non-standard endpoint pattern so
              get_available_regions("mq") is unreliable. This script scans
              all opted-in regions and lets unreachable ones fall into
              clean SKIPPED rows via BotoCoreError handling.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Amazon MQ Broker Is Not Publicly Accessible"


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
    """
    All opted-in regions enabled for this account. Amazon MQ uses a
    non-standard endpoint pattern so get_available_regions("mq") is
    unreliable - scan all opted-in regions and handle unreachable ones
    as SKIPPED via BotoCoreError.
    """
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def explain_error(e, action=""):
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
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_brokers(mq_client):
    """Paginate list_brokers - returns broker summary objects."""
    brokers, next_token = [], None
    while True:
        kwargs   = {"NextToken": next_token} if next_token else {}
        response = mq_client.list_brokers(**kwargs)
        brokers.extend(response.get("BrokerSummaries", []))
        next_token = response.get("NextToken")
        if not next_token:
            return brokers


def public_access_status(broker_detail):
    """
    Returns (status: str, evidence: str) from a describe_broker response.
    Includes engine type, deployment mode, and broker state for context.
    """
    engine_type      = broker_detail.get("EngineType",      "unknown")
    engine_version   = broker_detail.get("EngineVersion",   "unknown")
    deployment_mode  = broker_detail.get("DeploymentMode",  "unknown")
    broker_state     = broker_detail.get("BrokerState",     "unknown")
    publicly_accessible = broker_detail.get("PubliclyAccessible", False)

    context = (
        f"engine: {engine_type} {engine_version}, "
        f"mode: {deployment_mode}, "
        f"state: {broker_state}"
    )

    if not publicly_accessible:
        return (
            "COMPLIANT",
            f"Broker is not publicly accessible - endpoints are "
            f"accessible only within the VPC ({context})",
        )

    return (
        "NON_COMPLIANT",
        f"Broker is publicly accessible - endpoints are exposed on "
        f"the internet, bypassing VPC network controls ({context})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            mq = session.client("mq", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "EngineType": "N/A", "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            brokers = list_brokers(mq)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "EngineType": "N/A", "Status": "SKIPPED",
                "Evidence": explain_error(e, "mq:ListBrokers"),
            })
            continue

        for broker in brokers:
            broker_id   = broker.get("BrokerId",   "N/A")
            broker_name = broker.get("BrokerName", "N/A")
            broker_arn  = broker.get("BrokerArn") or (
                f"arn:aws:mq:{region}:{account_id}:broker:{broker_name}"
            )
            engine_type = broker.get("EngineType", "N/A")

            try:
                detail = mq.describe_broker(BrokerId=broker_id)
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": broker_name,
                    "ResourceArn": broker_arn, "EngineType": engine_type,
                    "Status": "SKIPPED",
                    "Evidence": explain_error(e, "mq:DescribeBroker"),
                })
                continue

            total_checked += 1
            status, evidence = public_access_status(detail)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  broker_name,
                "ResourceArn": broker_arn,
                "EngineType":  engine_type,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"amazonmq_broker_not_publicly_accessible_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId", "ResourceArn",
                "EngineType", "Status", "Evidence",
            ],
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

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO AMAZON MQ BROKERS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()