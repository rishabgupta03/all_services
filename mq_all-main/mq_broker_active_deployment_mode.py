#!/usr/bin/env python3
"""
Control     : Apache ActiveMQ broker is configured in active/standby
              multi-AZ deployment mode
Description : For every enabled region, lists all Amazon MQ brokers and
              checks each Apache ActiveMQ broker's deployment mode.
              A broker is compliant only if DeploymentMode is
              ACTIVE_STANDBY_MULTI_AZ.

              Scope:
              - Only EngineType ACTIVEMQ brokers are evaluated.
              - RabbitMQ brokers use CLUSTER_MULTI_AZ as their HA mode
                and are a separate engine type - they are written to the
                CSV as SKIPPED (out of scope) and not counted in
                total_checked.

              API efficiency: list_brokers returns both EngineType and
              DeploymentMode in the summary response - no per-broker
              describe_broker call is needed.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Apache ActiveMQ Broker Is Configured In Active/Standby Multi-AZ Deployment Mode"

COMPLIANT_MODE = "ACTIVE_STANDBY_MULTI_AZ"
IN_SCOPE_ENGINE = "ACTIVEMQ"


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


def list_brokers(mq_client) -> list:
    """Paginate list_brokers - returns full broker summary objects."""
    brokers, next_token = [], None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        response = mq_client.list_brokers(**kwargs)
        brokers.extend(response.get("BrokerSummaries", []))
        next_token = response.get("NextToken")
        if not next_token:
            return brokers


def evaluate_broker(broker: dict):
    """
    Returns (in_scope: bool, status: str, evidence: str).

    in_scope=False for non-ActiveMQ engines - written to CSV as SKIPPED
    but not counted in total_checked.
    """
    engine_type = broker.get("EngineType", "unknown")
    deployment_mode = broker.get("DeploymentMode", "unknown")
    broker_state = broker.get("BrokerState", "unknown")

    if engine_type != IN_SCOPE_ENGINE:
        return (
            False,
            "SKIPPED",
            f"Engine type is '{engine_type}' - not Apache ActiveMQ, "
            f"out of scope for this control",
        )

    if deployment_mode == COMPLIANT_MODE:
        return (
            True,
            "COMPLIANT",
            f"ActiveMQ broker is configured in ACTIVE_STANDBY_MULTI_AZ "
            f"deployment mode (broker state: {broker_state})",
        )

    return (
        True,
        "NON_COMPLIANT",
        f"ActiveMQ broker deployment mode is '{deployment_mode}' - "
        f"must be ACTIVE_STANDBY_MULTI_AZ for multi-AZ high availability "
        f"(broker state: {broker_state})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    regions = get_service_regions(session, "mq")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            mq = session.client("mq", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            brokers = list_brokers(mq)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "mq:ListBrokers"),
            })
            continue

        for broker in brokers:
            broker_name = broker.get("BrokerName", "N/A")
            broker_arn = broker.get("BrokerArn") or (
                f"arn:aws:mq:{region}:{account_id}:broker:{broker_name}"
            )

            in_scope, status, evidence = evaluate_broker(broker)

            if in_scope:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            # out-of-scope (RabbitMQ) still written to CSV for completeness

            results.append({
                "Region": region, "ResourceId": broker_name,
                "ResourceArn": broker_arn, "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"activemq_broker_active_standby_multiaz_{account_id}.csv"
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
        overall = "NO ACTIVEMQ BROKERS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (ActiveMQ brokers only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()