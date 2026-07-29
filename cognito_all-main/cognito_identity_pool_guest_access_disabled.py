#!/usr/bin/env python3
"""
Control : Cognito identity pool has guest access disabled

Logic   :
  For every Cognito Identity Pool in every enabled region,
  AllowUnauthenticatedIdentities must be False.

  What guest access means:
    AllowUnauthenticatedIdentities=True allows users who have NOT
    logged in (anonymous/guest users) to receive temporary AWS
    credentials from the identity pool. This is a security risk as
    it grants unauthenticated users access to AWS resources.

  API flow (two-step — no single describe-all call exists):
    Step 1: list_identity_pools  → get list of {IdentityPoolId, IdentityPoolName}
    Step 2: describe_identity_pool per pool → get AllowUnauthenticatedIdentities

  AllowUnauthenticatedIdentities = False → COMPLIANT   (guest access OFF)
  AllowUnauthenticatedIdentities = True  → NON_COMPLIANT (guest access ON)
  API error / access denied              → SKIPPED

  ARN format (constructed — not returned by API):
    arn:aws:cognito-identity:{region}:{account_id}:identitypool/{pool_id}
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Cognito identity pool has guest access disabled"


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
def list_all_identity_pools(client):
    """
    Paginate list_identity_pools manually using NextToken.
    MaxResults is REQUIRED by the API (1-60).
    Returns list of {IdentityPoolId, IdentityPoolName} dicts.
    """
    pools  = []
    kwargs = {"MaxResults": 60}
    while True:
        resp = client.list_identity_pools(**kwargs)
        pools.extend(resp.get("IdentityPools", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
        kwargs["NextToken"] = next_token
    return pools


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
            client = session.client("cognito-identity", region_name=region)
            pools  = list_all_identity_pools(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not pools:
            continue

        for pool in tqdm(pools, desc=f"  {region}", leave=False):
            pool_id   = pool.get("IdentityPoolId", "N/A")
            pool_name = pool.get("IdentityPoolName", "N/A")
            pool_arn  = (
                f"arn:aws:cognito-identity:{region}:"
                f"{account_id}:identitypool/{pool_id}"
            )

            try:
                detail = client.describe_identity_pool(
                    IdentityPoolId=pool_id
                )
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, pool_name, pool_id, pool_arn,
                    "SKIPPED",
                    f"describe_identity_pool failed: {code}",
                ))
                continue

            allow_unauth = detail.get("AllowUnauthenticatedIdentities", False)
            total_checked += 1

            if not allow_unauth:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"AllowUnauthenticatedIdentities=False — guest/anonymous "
                    f"access is DISABLED for identity pool '{pool_name}' "
                    f"(id: {pool_id}). Only authenticated users can obtain "
                    "AWS credentials from this pool."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"AllowUnauthenticatedIdentities=True — guest/anonymous "
                    f"access is ENABLED for identity pool '{pool_name}' "
                    f"(id: {pool_id}). Unauthenticated users can obtain "
                    "temporary AWS credentials without logging in. "
                    "Disable this setting unless explicitly required."
                )

            results.append(_row(
                account_id, region, pool_name, pool_id, pool_arn,
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, pool_name, pool_id, pool_arn, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "PoolName":         pool_name,
        "IdentityPoolId":   pool_id,
        "ResourceArn":      pool_arn,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"cognito_identity_pool_guest_access_disabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "PoolName", "IdentityPoolId",
        "ResourceArn", "Status", "Evidence",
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
        description="Check: Cognito identity pool has guest access disabled"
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