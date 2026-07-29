#!/usr/bin/env python3
"""
Control: Elastic Beanstalk environment has managed platform updates enabled.

Checks every Elastic Beanstalk environment in every enabled region and
verifies that managed platform updates are enabled via the
"aws:elasticbeanstalk:managedactions" / "ManagedActionsEnabled"
configuration option.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


MANAGED_ACTIONS_NAMESPACE = "aws:elasticbeanstalk:managedactions"
MANAGED_ACTIONS_OPTION_NAME = "ManagedActionsEnabled"

UPDATE_LEVEL_NAMESPACE = "aws:elasticbeanstalk:managedactions:platformupdate"
UPDATE_LEVEL_OPTION_NAME = "UpdateLevel"


def get_managed_updates_settings(eb, application_name, environment_name):
    """Returns (enabled: bool|None, update_level: str|None)."""
    response = eb.describe_configuration_settings(
        ApplicationName=application_name,
        EnvironmentName=environment_name
    )
    enabled = None
    update_level = None
    for config in response.get("ConfigurationSettings", []):
        for option in config.get("OptionSettings", []):
            namespace = option.get("Namespace")
            name = option.get("OptionName")
            if namespace == MANAGED_ACTIONS_NAMESPACE and name == MANAGED_ACTIONS_OPTION_NAME:
                enabled = option.get("Value", "false").lower() == "true"
            elif namespace == UPDATE_LEVEL_NAMESPACE and name == UPDATE_LEVEL_OPTION_NAME:
                update_level = option.get("Value")
    return enabled, update_level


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
            eb = session.client("elasticbeanstalk", region_name=region)
            environments = eb.describe_environments().get("Environments", [])
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "EnvironmentName": "N/A",
                "EnvironmentArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for env in environments:
            total_checked += 1
            env_name = env.get("EnvironmentName", "N/A")
            app_name = env.get("ApplicationName", "N/A")
            env_arn = env.get("EnvironmentArn", "N/A")

            try:
                enabled, update_level = get_managed_updates_settings(eb, app_name, env_name)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "EnvironmentName": env_name,
                    "EnvironmentArn": env_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            if enabled is True:
                status = "COMPLIANT"
                compliant += 1
                level_note = f", update level: {update_level}" if update_level else ""
                evidence = f"Managed platform updates are enabled{level_note}"
            elif enabled is False:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Managed platform updates are disabled"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "ManagedActionsEnabled option not configured (defaults to disabled)"

            results.append({
                "Region": region,
                "EnvironmentName": env_name,
                "EnvironmentArn": env_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"eb_managed_platform_updates_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "EnvironmentName", "EnvironmentArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "EnvironmentName": row["EnvironmentName"],
                "EnvironmentArn": row["EnvironmentArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Elastic Beanstalk environments have managed platform updates enabled."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Elastic Beanstalk - Managed Platform Updates Enabled"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()