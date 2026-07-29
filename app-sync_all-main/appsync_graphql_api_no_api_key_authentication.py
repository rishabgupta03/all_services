#!/usr/bin/env python3
"""
Control : AWS AppSync GraphQL API does not use API key authentication

Logic   :
  API key authentication is weak — it's a static, long-lived key passed
  via the x-api-key header. It is recommended only for development/public
  APIs, not production.

  An API uses API_KEY if:
    1. authenticationType == "API_KEY"   (primary/default auth mode)
    OR
    2. Any entry in additionalAuthenticationProviders has
       authenticationType == "API_KEY"   (secondary auth mode)

  BOTH places must be checked — an API is NON_COMPLIANT if API_KEY
  appears in EITHER location.

  COMPLIANT     → API_KEY not found in primary OR additional auth
  NON_COMPLIANT → API_KEY found in primary auth
                  OR API_KEY found in additional auth providers
                  OR both
  SKIPPED       → MERGED API (auth is on source APIs) or access error

  Valid authenticationType values:
    API_KEY | AWS_IAM | AMAZON_COGNITO_USER_POOLS | OPENID_CONNECT | AWS_LAMBDA
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "AWS AppSync GraphQL API does not use API key authentication"
API_KEY_AUTH = "API_KEY"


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
def list_all_apis(client):
    """Paginate list_graphql_apis and return all API dicts."""
    apis      = []
    paginator = client.get_paginator("list_graphql_apis")
    for page in paginator.paginate():
        apis.extend(page.get("graphqlApis", []))
    return apis


def check_api_key_usage(api):
    """
    Returns (primary_uses_api_key, additional_uses_api_key, additional_api_key_count).
    Checks both primary authenticationType and additionalAuthenticationProviders.
    """
    primary_auth    = api.get("authenticationType", "")
    primary_api_key = primary_auth == API_KEY_AUTH

    additional_providers = api.get("additionalAuthenticationProviders", [])
    additional_api_key_count = sum(
        1 for p in additional_providers
        if p.get("authenticationType") == API_KEY_AUTH
    )
    additional_api_key = additional_api_key_count > 0

    return primary_api_key, additional_api_key, additional_api_key_count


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
            client = session.client("appsync", region_name=region)
            apis   = list_all_apis(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A", "N/A",
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not apis:
            continue

        for api in tqdm(apis, desc=f"  {region}", leave=False):
            api_name = api.get("name", "N/A")
            api_id   = api.get("apiId", "N/A")
            api_arn  = api.get("arn", "N/A")
            api_type = api.get("apiType", "GRAPHQL")

            # ── MERGED APIs: auth is on source APIs, skip ──────────────
            if api_type == "MERGED":
                skipped += 1
                results.append(_row(
                    account_id, region, api_name, api_id, api_arn,
                    api_type, "N/A", "SKIPPED",
                    f"MERGED API — authentication is configured on the "
                    "source APIs, not on the merged API itself.",
                ))
                continue

            total_checked += 1

            primary_auth     = api.get("authenticationType", "N/A")
            additional_count = len(api.get("additionalAuthenticationProviders", []))
            additional_types = ", ".join(
                p.get("authenticationType", "?")
                for p in api.get("additionalAuthenticationProviders", [])
            ) or "none"

            primary_api_key, additional_api_key, add_api_key_count = \
                check_api_key_usage(api)

            uses_api_key = primary_api_key or additional_api_key

            if not uses_api_key:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"API '{api_name}' does not use API_KEY authentication. "
                    f"Primary auth: {primary_auth}. "
                    f"Additional auth providers ({additional_count}): "
                    f"{additional_types}."
                )
            else:
                non_compliant += 1
                reasons = []
                if primary_api_key:
                    reasons.append(
                        f"primary authenticationType is API_KEY"
                    )
                if additional_api_key:
                    reasons.append(
                        f"API_KEY found in {add_api_key_count} additional "
                        "authentication provider(s)"
                    )
                status   = "NON_COMPLIANT"
                evidence = (
                    f"API '{api_name}' uses API_KEY authentication: "
                    f"{'; '.join(reasons)}. "
                    f"Primary auth: {primary_auth}. "
                    f"Additional auth providers ({additional_count}): "
                    f"{additional_types}. "
                    "Replace API_KEY with AWS_IAM, AMAZON_COGNITO_USER_POOLS, "
                    "OPENID_CONNECT, or AWS_LAMBDA for stronger authentication."
                )

            results.append(_row(
                account_id, region, api_name, api_id, api_arn,
                api_type, primary_auth, status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, api_name, api_id, api_arn,
         api_type, primary_auth, status, evidence):
    return {
        "Account":             account,
        "Region":              region,
        "ApiName":             api_name,
        "ApiId":               api_id,
        "ResourceArn":         api_arn,
        "ApiType":             api_type,
        "PrimaryAuthType":     primary_auth,
        "Status":              status,
        "Evidence":            evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"appsync_no_api_key_auth_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "ApiName", "ApiId", "ResourceArn",
        "ApiType", "PrimaryAuthType", "Status", "Evidence",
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
        description="Check: AppSync GraphQL API does not use API key authentication"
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