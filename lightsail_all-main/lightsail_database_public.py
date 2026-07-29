#!/usr/bin/env python3
"""
Control : Lightsail database public access disabled

Logic   :
  For every Lightsail relational database in every enabled region,
  publiclyAccessible must be False.

  publiclyAccessible = False → COMPLIANT   (private, Lightsail-only access)
  publiclyAccessible = True  → NON_COMPLIANT (accessible from internet)

  What publiclyAccessible means in Lightsail:
    True  → Database endpoint is reachable from outside your Lightsail
            account — anyone on the internet with credentials can connect.
    False → Database is only accessible from Lightsail instances and
            resources in the same region as the database.

  IMPORTANT Lightsail-specific API behaviours handled:
    1. Pagination uses 'nextPageToken' (NOT 'NextToken' like most AWS APIs)
    2. get_relational_databases is a paginated operation
    3. Lightsail is NOT available in all AWS regions — the API returns
       UnsupportedRegionException for unsupported regions — handled as
       region-level SKIP (not a failure)
    4. ARN is directly returned in the response as 'arn'
    5. Region info is in db['location']['regionName']
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Lightsail database public access disabled"

# Lightsail is NOT available in all regions — these are the known
# supported regions as of 2024. The script still tries all opted-in
# regions and skips gracefully on UnsupportedRegionException.
LIGHTSAIL_SUPPORTED_REGIONS = {
    "us-east-1", "us-east-2", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-central-1", "eu-north-1",
    "ap-south-1", "ap-southeast-1", "ap-southeast-2",
    "ap-northeast-1", "ap-northeast-2",
    "ca-central-1",
}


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
def list_all_databases(client):
    """
    Paginate get_relational_databases.
    IMPORTANT: Lightsail uses 'nextPageToken' NOT 'NextToken'.
    Returns list of database dicts.
    """
    databases = []
    kwargs    = {}
    while True:
        resp = client.get_relational_databases(**kwargs)
        databases.extend(resp.get("relationalDatabases", []))
        next_token = resp.get("nextPageToken")   # Lightsail-specific key
        if not next_token:
            break
        kwargs["pageToken"] = next_token         # Lightsail-specific param
    return databases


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
            client    = session.client("lightsail", region_name=region)
            databases = list_all_databases(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            # Lightsail not available in this region
            if code in ("UnsupportedRegionException",
                        "InvalidInputException",
                        "RegionDisabledException"):
                # Silently skip — not a compliance issue
                continue
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not databases:
            continue

        for db in tqdm(databases, desc=f"  {region}", leave=False):
            db_name    = db.get("name", "N/A")
            db_arn     = db.get("arn", "N/A")
            db_engine  = db.get("engine", "N/A")
            db_version = db.get("engineVersion", "N/A")
            db_state   = db.get("state", "N/A")
            db_region  = db.get("location", {}).get("regionName", region)

            publicly_accessible = db.get("publiclyAccessible", False)
            total_checked += 1

            if not publicly_accessible:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"publiclyAccessible=False — database '{db_name}' "
                    f"(engine: {db_engine} {db_version}, state: {db_state}) "
                    "is only accessible from Lightsail resources in the "
                    f"same region ({db_region}). Not reachable from internet."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"publiclyAccessible=True — database '{db_name}' "
                    f"(engine: {db_engine} {db_version}, state: {db_state}) "
                    "is accessible from outside the Lightsail account. "
                    "Anyone on the internet with credentials can connect. "
                    "Disable public access to restrict connectivity to "
                    "Lightsail resources in the same region only."
                )

            results.append(_row(
                account_id, db_region, db_name, db_arn,
                db_engine, db_version, db_state,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, db_name, db_arn,
         engine, version, state, status, evidence):
    return {
        "Account":            account,
        "Region":             region,
        "DatabaseName":       db_name,
        "ResourceArn":        db_arn,
        "Engine":             engine,
        "EngineVersion":      version,
        "State":              state,
        "Status":             status,
        "Evidence":           evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"lightsail_database_public_access_disabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "DatabaseName", "ResourceArn",
        "Engine", "EngineVersion", "State", "Status", "Evidence",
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
        description="Check: Lightsail database public access disabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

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