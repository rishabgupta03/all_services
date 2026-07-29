#!/usr/bin/env python3
"""
Control     : Resource Explorer indexes exist
Description : Scans all enabled regions for AWS Resource Explorer 2 indexes.
              The control is satisfied if at least one index exists anywhere
              in the account.

              Index types:
              - AGGREGATOR : aggregates resources from all regions into one
                             searchable index (recommended, max one per
                             account)
              - LOCAL      : indexes resources in a single region only

              CSV output:
              - One row per index found (all COMPLIANT)
              - One account-level NON_COMPLIANT row if no indexes exist
                in any region, PROVIDED at least one region was
                successfully scanned
              - One account-level SKIPPED/INCONCLUSIVE row if every
                region failed to be scanned (e.g. connectivity/SSL
                errors) - this is NOT the same as "no indexes exist"
                and must never be reported as NON_COMPLIANT

              This structure gives the clearest picture: compliant accounts
              show which regions have indexes and what type; genuinely
              non-compliant accounts get a single actionable finding;
              accounts where the scan itself failed get an inconclusive
              finding instead of a false compliance claim.

              Note: Resource Explorer 2 is not available in all regions.
              Regions where the service has no endpoint produce SKIPPED
              rows via BotoCoreError handling. If SOME regions succeed
              and genuinely have no indexes, the result is NON_COMPLIANT.
              If ALL regions fail (e.g. SSLError, network/proxy issues),
              the result is INCONCLUSIVE - the script has no real data
              to base a compliance judgment on.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "Resource Explorer Indexes Exist"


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
    """All opted-in regions enabled for this account."""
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


def list_indexes(re2_client):
    """Paginate list_indexes - returns all index objects in this region."""
    indexes   = []
    paginator = re2_client.get_paginator("list_indexes")
    for page in paginator.paginate():
        indexes.extend(page.get("Indexes", []))
    return indexes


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

    # Collect all indexes across all regions before deciding compliance.
    # Regions where RE2 has no endpoint, or where the call fails for any
    # reason (including connectivity/SSL errors), produce SKIPPED rows
    # but do not by themselves prevent other regions from being evaluated.
    indexes_found       = []
    skipped_rows        = []
    regions_successfully_scanned = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            re2 = session.client("resource-explorer-2", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped_rows.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "IndexType": "N/A", "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            regional_indexes = list_indexes(re2)
        except (ClientError, BotoCoreError) as e:
            # BotoCoreError covers EndpointConnectionError for regions
            # where Resource Explorer 2 is not available, AND connectivity
            # failures like SSLError. Both land here as SKIPPED - neither
            # is evidence of "no indexes exist".
            skipped_rows.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "IndexType": "N/A", "Status": "SKIPPED",
                "Evidence": explain_error(
                    e, "resource-explorer-2:ListIndexes"
                ),
            })
            continue

        # This region was successfully queried (even if it returned zero
        # indexes) - it counts as real evidence toward a compliance verdict.
        regions_successfully_scanned += 1

        for index in regional_indexes:
            indexes_found.append({
                "region":     region,
                "arn":        index.get("Arn", f"arn:aws:resource-explorer-2:{region}:{account_id}:index/unknown"),
                "index_type": index.get("Type",   "UNKNOWN"),
                "state":      index.get("Status", "UNKNOWN"),
            })

    # Skipped rows go into results regardless of compliance outcome
    skipped += len(skipped_rows)
    results.extend(skipped_rows)

    if indexes_found:
        # One COMPLIANT row per index found
        for idx in indexes_found:
            total_checked += 1
            compliant     += 1
            results.append({
                "Region":      idx["region"],
                "ResourceId":  idx["arn"].split("/")[-1],
                "ResourceArn": idx["arn"],
                "IndexType":   idx["index_type"],
                "Status":      "COMPLIANT",
                "Evidence":    (
                    f"Resource Explorer {idx['index_type']} index exists "
                    f"in region '{idx['region']}' "
                    f"(index state: {idx['state']})"
                    + (
                        " - AGGREGATOR index provides cross-region coverage"
                        if idx["index_type"] == "AGGREGATOR"
                        else " - LOCAL index covers this region only"
                    )
                ),
            })
    elif regions_successfully_scanned > 0:
        # At least one region was genuinely, successfully checked and
        # returned zero indexes, and no other region found any either -
        # this IS real evidence of non-compliance.
        total_checked += 1
        non_compliant += 1
        results.append({
            "Region":      "all-regions",
            "ResourceId":  f"account/{account_id}",
            "ResourceArn": f"arn:aws:resource-explorer-2:::{account_id}",
            "IndexType":   "N/A",
            "Status":      "NON_COMPLIANT",
            "Evidence":    (
                f"No Resource Explorer indexes found in any of the "
                f"{regions_successfully_scanned} region(s) successfully "
                f"scanned. Create an AGGREGATOR index in one region to "
                f"enable cross-region resource search, or LOCAL indexes "
                f"in individual regions."
            ),
        })
    else:
        # EVERY region failed to be scanned - we have zero real data.
        # This must NOT be reported as NON_COMPLIANT: it is inconclusive.
        skipped += 1
        results.append({
            "Region":      "all-regions",
            "ResourceId":  f"account/{account_id}",
            "ResourceArn": f"arn:aws:resource-explorer-2:::{account_id}",
            "IndexType":   "N/A",
            "Status":      "SKIPPED",
            "Evidence":    (
                "Every scanned region failed to be queried (see per-region "
                "Evidence rows above for exact errors, e.g. SSLError) - "
                "no region was successfully checked, so index presence "
                "could not be determined. This is inconclusive, not "
                "evidence of non-compliance. Common causes: TLS/SSL "
                "interception (corporate proxy/MITM), broken CA bundle, "
                "clock skew, or no network egress to the AWS API endpoints "
                "from the machine running this script."
            ),
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"resource_explorer_indexes_exist_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId", "ResourceArn",
                "IndexType", "Status", "Evidence",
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

    if total_checked == 0:
        overall = "INCONCLUSIVE - all regions skipped, see CSV Evidence column"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (indexes found)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}  (regions with no RE2 endpoint, or scan failures)")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
