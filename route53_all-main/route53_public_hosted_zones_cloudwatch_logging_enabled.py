#!/usr/bin/env python3
"""
Control   : Route 53 Public Hosted Zone has Query Logging Enabled to a
            CloudWatch Logs Log Group
Service   : Amazon Route 53 (global)
Scope     : Global - Route 53 hosted zones are global; query logging
            configuration is checked via a single global API call per zone,
            no region looping needed.

Logic:
  - Route 53 query logging is ONLY supported for PUBLIC hosted zones.
    Private hosted zones do not support this feature at all, so they are
    out of scope for this control and are excluded (not flagged either way).
  - For each public hosted zone, list_query_logging_configs(HostedZoneId=...)
    is called. A non-empty result means a CloudWatch Logs log group is
    actively receiving query logs for that zone.
      - Config present  -> COMPLIANT  (evidence includes the log group ARN)
      - Config absent   -> NON_COMPLIANT (no query logging configured)
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Route 53 Public Hosted Zone has Query Logging Enabled to CloudWatch Logs"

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
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "NoSuchHostedZone": "Hosted zone not found (may have been deleted mid-scan)",
        "InvalidInput": "Invalid request to Route 53",
    }
    return reasons.get(code, f"AWS error ({code})")


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    r53 = session.client("route53")  # Route 53 is global - single client, no region looping

    try:
        all_zones = []
        zone_paginator = r53.get_paginator("list_hosted_zones")
        for page in zone_paginator.paginate():
            all_zones.extend(page.get("HostedZones", []))
    except ClientError as e:
        print(f"ERROR: Unable to list hosted zones - {classify_client_error(e)}")
        return results, total_checked, compliant, non_compliant, skipped

    public_zones = [z for z in all_zones if not z.get("Config", {}).get("PrivateZone", False)]
    print(f"\nTotal Hosted Zones Found : {len(all_zones)}")
    print(f"Public Hosted Zones (in scope) : {len(public_zones)}\n")

    for zone in tqdm(public_zones, desc="Checking Public Zones"):
        zone_id = zone["Id"].split("/")[-1]
        zone_name = zone.get("Name", "N/A")
        total_checked += 1
        resource_arn = f"arn:aws:route53:::hostedzone/{zone_id}"

        try:
            configs = []
            log_paginator = r53.get_paginator("list_query_logging_configs")
            for page in log_paginator.paginate(HostedZoneId=zone_id):
                configs.extend(page.get("QueryLoggingConfigs", []))

            if configs:
                compliant += 1
                log_group_arn = configs[0].get("CloudWatchLogsLogGroupArn", "Unknown")
                results.append({
                    "HostedZoneId": zone_id,
                    "ZoneName": zone_name,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": f"Query logging enabled to CloudWatch Logs log group: {log_group_arn}",
                })
            else:
                non_compliant += 1
                results.append({
                    "HostedZoneId": zone_id,
                    "ZoneName": zone_name,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": "No query logging configuration found for this public hosted zone",
                })

        except ClientError as e:
            skipped += 1
            results.append({
                "HostedZoneId": zone_id,
                "ZoneName": zone_name,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"route53_query_logging_check_{account_id}.csv"
    fieldnames = ["Account", "HostedZoneId", "ZoneName", "ResourceArn", "Status", "Evidence"]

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

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()