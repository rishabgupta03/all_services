#!/usr/bin/env python3
"""
Control : Redshift cluster has audit logging enabled

Logic   :
  For every Redshift cluster in every enabled region,
  describe_logging_status must return LoggingEnabled = True.

  LoggingEnabled = True  → COMPLIANT   (logs going to S3 or CloudWatch)
  LoggingEnabled = False → NON_COMPLIANT (audit logging is off)

  Additional check — logging enabled but delivery failing:
    If LoggingEnabled=True but LastFailureTime is more recent than
    LastSuccessfulDeliveryTime → still COMPLIANT but evidence warns
    about delivery failures so your senior can investigate.

  LogDestinationType values (both are valid for this control):
    s3         → logs delivered to an S3 bucket
    cloudwatch → logs delivered to CloudWatch Logs

  API flow (two-step):
    Step 1: describe_clusters (paginated via Marker)
            → list all clusters with identifiers and ARN info
    Step 2: describe_logging_status(ClusterIdentifier)
            → get LoggingEnabled, LogDestinationType, LogExports,
              LastSuccessfulDeliveryTime, LastFailureTime,
              LastFailureMessage

  Note: describe_logging_status takes ClusterIdentifier (NOT ARN).
        ARN is constructed from response fields.
        Skips clusters in 'deleting' or 'deleted' state.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Redshift cluster has audit logging enabled"

# States where cluster is being deleted — skip these
SKIP_STATES = {"deleting", "deleted"}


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
def list_all_clusters(client):
    """
    Paginate describe_clusters using Marker.
    Returns list of cluster dicts.
    """
    clusters  = []
    paginator = client.get_paginator("describe_clusters")
    for page in paginator.paginate():
        clusters.extend(page.get("Clusters", []))
    return clusters


def get_logging_status(client, cluster_id):
    """
    Call describe_logging_status for a single cluster.
    Returns the response dict.
    """
    return client.describe_logging_status(ClusterIdentifier=cluster_id)


def delivery_warning(log_status):
    """
    Check if logging is enabled but delivery is failing.
    Returns warning string or empty string.
    """
    last_success = log_status.get("LastSuccessfulDeliveryTime")
    last_failure = log_status.get("LastFailureTime")
    failure_msg  = log_status.get("LastFailureMessage", "")

    if last_failure and last_success and last_failure > last_success:
        return (
            f" WARNING: Log delivery is failing since {last_failure} "
            f"(last success: {last_success}). "
            f"Failure reason: {failure_msg}."
        )
    if last_failure and not last_success:
        return (
            f" WARNING: Log delivery has never succeeded. "
            f"Last failure: {last_failure}. "
            f"Reason: {failure_msg}."
        )
    return ""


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
            client   = session.client("redshift", region_name=region)
            clusters = list_all_clusters(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not clusters:
            continue

        for cluster in tqdm(clusters, desc=f"  {region}", leave=False):
            cluster_id    = cluster.get("ClusterIdentifier", "N/A")
            cluster_state = cluster.get("ClusterStatus", "N/A")
            node_type     = cluster.get("NodeType", "N/A")
            num_nodes     = cluster.get("NumberOfNodes", "N/A")
            cluster_arn   = (
                f"arn:aws:redshift:{region}:{account_id}"
                f":cluster:{cluster_id}"
            )

            # Skip clusters being deleted
            if cluster_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, "N/A", "N/A", "N/A",
                    "SKIPPED",
                    f"Cluster is in '{cluster_state}' state — skipping.",
                ))
                continue

            # ── Step 2: get logging status ─────────────────────────────
            try:
                log_status = get_logging_status(client, cluster_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, cluster_id, cluster_arn,
                    cluster_state, "N/A", "N/A", "N/A",
                    "SKIPPED",
                    f"describe_logging_status failed: {code}",
                ))
                continue

            logging_enabled  = log_status.get("LoggingEnabled", False)
            log_dest_type    = log_status.get("LogDestinationType", "N/A")
            log_exports      = ", ".join(
                log_status.get("LogExports", [])) or "N/A"
            bucket_name      = log_status.get("BucketName", "N/A")
            last_success     = log_status.get(
                "LastSuccessfulDeliveryTime", "never")

            total_checked += 1

            if logging_enabled:
                compliant += 1
                status    = "COMPLIANT"
                dest_info = (
                    f"S3 bucket: {bucket_name}"
                    if log_dest_type == "s3"
                    else f"CloudWatch Logs"
                )
                warn = delivery_warning(log_status)
                evidence = (
                    f"Audit logging is ENABLED for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, node: {node_type} x{num_nodes}). "
                    f"Destination: {log_dest_type} ({dest_info}). "
                    f"Log exports: {log_exports}. "
                    f"Last successful delivery: {last_success}."
                    f"{warn}"
                )
            else:
                non_compliant += 1
                status    = "NON_COMPLIANT"
                evidence  = (
                    f"Audit logging is DISABLED for cluster '{cluster_id}' "
                    f"(state: {cluster_state}, node: {node_type} x{num_nodes}). "
                    "Enable audit logging to capture connection attempts, "
                    "user activity, and query execution for compliance and "
                    "security monitoring. Logs can be sent to S3 or "
                    "CloudWatch Logs."
                )

            results.append(_row(
                account_id, region, cluster_id, cluster_arn,
                cluster_state, str(logging_enabled),
                log_dest_type, log_exports,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, cluster_id, cluster_arn,
         cluster_state, logging_enabled, log_dest_type,
         log_exports, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "ClusterIdentifier": cluster_id,
        "ResourceArn":      cluster_arn,
        "ClusterState":     cluster_state,
        "LoggingEnabled":   logging_enabled,
        "LogDestinationType": log_dest_type,
        "LogExports":       log_exports,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"redshift_cluster_audit_logging_enabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ClusterIdentifier", "ResourceArn",
        "ClusterState", "LoggingEnabled", "LogDestinationType",
        "LogExports", "Status", "Evidence",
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
        description="Check: Redshift cluster has audit logging enabled"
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