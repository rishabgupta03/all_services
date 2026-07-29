#!/usr/bin/env python3

"""
Check ID : rds_instance_transport_encrypted
Title    : RDS instance or cluster enforces SSL/TLS encryption for client connections
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS instance or cluster enforces SSL/TLS encryption for client connections"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_instance_transport_encrypted-audit"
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

def error_code(exc):
    """Pull a clean error code out of a ClientError, fallback to str(exc)."""
    try:
        return exc.response["Error"]["Code"]
    except Exception:
        return str(exc)

TRANSPORT_PARAM_MAP = {
    "mysql": ("require_secure_transport", "1"),
    "mariadb": ("require_secure_transport", "1"),
    "aurora-mysql": ("require_secure_transport", "1"),
    "postgres": ("rds.force_ssl", "1"),
    "aurora-postgresql": ("rds.force_ssl", "1"),
}


def get_parameter_value(client, group_name, param_name, is_cluster):
    """Look up a single parameter's current value from a DB or cluster parameter group."""
    paginator_name = "describe_db_cluster_parameters" if is_cluster else "describe_db_parameters"
    key_arg = "DBClusterParameterGroupName" if is_cluster else "DBParameterGroupName"

    paginator = client.get_paginator(paginator_name)
    for page in paginator.paginate(**{key_arg: group_name}):
        for param in page.get("Parameters", []):
            if param.get("ParameterName") == param_name:
                return param.get("ParameterValue")

    return None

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
            client = session.client("rds", region_name=region)

            inst_paginator = client.get_paginator("describe_db_instances")
            instances = []
            for page in inst_paginator.paginate():
                instances.extend(page.get("DBInstances", []))

            cluster_paginator = client.get_paginator("describe_db_clusters")
            clusters = []
            for page in cluster_paginator.paginate():
                clusters.extend(page.get("DBClusters", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list DB resources: {error_code(e)}"
            })
            continue

        for instance in instances:

            total_checked += 1
            resource_id = instance.get("DBInstanceIdentifier", "N/A")
            resource_arn = instance.get("DBInstanceArn", "N/A")
            engine = instance.get("Engine")
            mapping = TRANSPORT_PARAM_MAP.get(engine)

            if not mapping:
                status = "SKIPPED"
                skipped += 1
                evidence = f"Transport encryption enforcement not evaluated for engine '{engine}'"
            else:
                param_name, expected_value = mapping
                group_name = instance.get("DBParameterGroups", [{}])[0].get("DBParameterGroupName")

                try:
                    value = get_parameter_value(client, group_name, param_name, is_cluster=False)

                    if value == expected_value:
                        status = "COMPLIANT"
                        compliant += 1
                        evidence = f"Parameter '{param_name}' enforces SSL/TLS ({value})"
                    else:
                        status = "NON_COMPLIANT"
                        non_compliant += 1
                        evidence = f"Parameter '{param_name}' does not enforce SSL/TLS (value: {value})"

                except ClientError as e:
                    status = "SKIPPED"
                    skipped += 1
                    evidence = f"Could not read parameter group: {error_code(e)}"

            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

        for cluster in clusters:

            total_checked += 1
            resource_id = cluster.get("DBClusterIdentifier", "N/A")
            resource_arn = cluster.get("DBClusterArn", "N/A")
            engine = cluster.get("Engine")
            mapping = TRANSPORT_PARAM_MAP.get(engine)

            if not mapping:
                status = "SKIPPED"
                skipped += 1
                evidence = f"Transport encryption enforcement not evaluated for engine '{engine}'"
            else:
                param_name, expected_value = mapping
                group_name = cluster.get("DBClusterParameterGroup")

                try:
                    value = get_parameter_value(client, group_name, param_name, is_cluster=True)

                    if value == expected_value:
                        status = "COMPLIANT"
                        compliant += 1
                        evidence = f"Parameter '{param_name}' enforces SSL/TLS ({value})"
                    else:
                        status = "NON_COMPLIANT"
                        non_compliant += 1
                        evidence = f"Parameter '{param_name}' does not enforce SSL/TLS (value: {value})"

                except ClientError as e:
                    status = "SKIPPED"
                    skipped += 1
                    evidence = f"Could not read cluster parameter group: {error_code(e)}"

            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"rds_instance_transport_encrypted_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {CONTROL_NAME}")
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
