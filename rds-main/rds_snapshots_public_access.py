#!/usr/bin/env python3

"""
Check ID : rds_snapshots_public_access
Title    : RDS snapshot is not publicly shared
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "RDS snapshot is not publicly shared"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="rds_snapshots_public_access-audit"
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

            db_snap_paginator = client.get_paginator("describe_db_snapshots")
            db_snapshots = []
            for page in db_snap_paginator.paginate(SnapshotType="manual"):
                db_snapshots.extend(page.get("DBSnapshots", []))

            cluster_snap_paginator = client.get_paginator("describe_db_cluster_snapshots")
            cluster_snapshots = []
            for page in cluster_snap_paginator.paginate(SnapshotType="manual"):
                cluster_snapshots.extend(page.get("DBClusterSnapshots", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list snapshots: {error_code(e)}"
            })
            continue

        for snap in db_snapshots:

            total_checked += 1
            resource_id = snap.get("DBSnapshotIdentifier", "N/A")
            resource_arn = snap.get("DBSnapshotArn", "N/A")

            try:
                attrs = client.describe_db_snapshot_attributes(
                    DBSnapshotIdentifier=resource_id
                )["DBSnapshotAttributesResult"]["DBSnapshotAttributes"]

                is_public = any(
                    a.get("AttributeName") == "restore" and "all" in a.get("AttributeValues", [])
                    for a in attrs
                )

                if is_public:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = "Snapshot restore attribute is shared with 'all' (public)"
                else:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = "Snapshot is not publicly shared"

            except ClientError as e:
                status = "SKIPPED"
                skipped += 1
                evidence = f"Could not read snapshot attributes: {error_code(e)}"

            results.append({
                "Region": region,
                "ResourceId": resource_id,
                "ResourceArn": resource_arn,
                "Status": status,
                "Evidence": evidence
            })

        for snap in cluster_snapshots:

            total_checked += 1
            resource_id = snap.get("DBClusterSnapshotIdentifier", "N/A")
            resource_arn = snap.get("DBClusterSnapshotArn", "N/A")

            try:
                attrs = client.describe_db_cluster_snapshot_attributes(
                    DBClusterSnapshotIdentifier=resource_id
                )["DBClusterSnapshotAttributesResult"]["DBClusterSnapshotAttributes"]

                is_public = any(
                    a.get("AttributeName") == "restore" and "all" in a.get("AttributeValues", [])
                    for a in attrs
                )

                if is_public:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = "Cluster snapshot restore attribute is shared with 'all' (public)"
                else:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = "Cluster snapshot is not publicly shared"

            except ClientError as e:
                status = "SKIPPED"
                skipped += 1
                evidence = f"Could not read cluster snapshot attributes: {error_code(e)}"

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
    filename = f"rds_snapshots_public_access_{account_id}.csv"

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
