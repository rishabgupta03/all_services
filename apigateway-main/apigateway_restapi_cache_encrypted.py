#!/usr/bin/env python3
"""
Control     : API Gateway REST API stage cache data is encrypted at rest
Description : For every enabled region, lists all API Gateway REST APIs
              then checks each stage's cache encryption configuration.

              Evaluation per stage:
              - cacheClusterEnabled = False → SKIPPED (cache not in use,
                nothing to encrypt, not counted in total_checked)
              - cacheClusterEnabled = True:
                  * Check methodSettings["*/*"].cacheDataEncrypted
                    (the default setting applied to all methods)
                  * Check all per-method settings for any explicit
                    cacheDataEncrypted = False override
                  * COMPLIANT if all settings have cacheDataEncrypted True
                  * NON_COMPLIANT if any setting has cacheDataEncrypted
                    False or absent (absent defaults to False in the API)
                    - evidence names every non-encrypted method path

              API efficiency: get_stages returns all stages for an API
              in a single call including full methodSettings - no per-stage
              describe call needed.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "API Gateway REST API Stage Cache Data Is Encrypted At Rest"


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


def get_service_regions(session, service_name):
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled   = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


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


def list_rest_apis(apigw_client):
    """Paginate get_rest_apis - returns full API objects."""
    apis      = []
    paginator = apigw_client.get_paginator("get_rest_apis")
    for page in paginator.paginate():
        apis.extend(page.get("items", []))
    return apis


def evaluate_stage_cache(stage, api_name):
    """
    Returns (in_scope: bool, status: str, evidence: str).

    in_scope=False when cache is not enabled - written to CSV as
    SKIPPED but not counted in total_checked.

    Checks the */* default method setting first then all per-method
    overrides. Any path with cacheDataEncrypted absent or False fails.
    """
    stage_name          = stage.get("stageName",          "unknown")
    cache_enabled       = stage.get("cacheClusterEnabled", False)
    cache_size          = stage.get("cacheClusterSize",    "N/A")
    method_settings     = stage.get("methodSettings")     or {}

    if not cache_enabled:
        return (
            False,
            "SKIPPED",
            f"Stage '{stage_name}' on API '{api_name}' has cache "
            f"disabled (cacheClusterEnabled=False) - out of scope",
        )

    # Cache is enabled - check all methodSettings entries
    unencrypted = []
    encrypted   = []

    if not method_settings:
        # Cache enabled but no method settings at all - defaults to
        # unencrypted since cacheDataEncrypted is absent
        unencrypted.append(
            "*/* (no methodSettings configured - cacheDataEncrypted "
            "defaults to False)"
        )
    else:
        for path_key, settings in method_settings.items():
            cache_data_encrypted = settings.get("cacheDataEncrypted", False)
            caching_on_method    = settings.get("cachingEnabled", False)

            # Only flag paths where caching is enabled but unencrypted,
            # or the default */* path regardless (controls all methods)
            if path_key == "*/*" or caching_on_method:
                if cache_data_encrypted:
                    encrypted.append(path_key)
                else:
                    unencrypted.append(path_key)

    context = (
        f"stage '{stage_name}' on API '{api_name}', "
        f"cache size: {cache_size}"
    )

    if unencrypted:
        # Cap display at 10 paths to keep evidence readable
        shown   = unencrypted[:10]
        extra   = len(unencrypted) - 10
        display = "; ".join(shown)
        if extra > 0:
            display += f" (and {extra} more)"
        return (
            True,
            "NON_COMPLIANT",
            f"Cache is enabled but cacheDataEncrypted=False for "
            f"{len(unencrypted)} method path(s): {display} | {context}",
        )

    encrypted_summary = ", ".join(encrypted[:5])
    if len(encrypted) > 5:
        encrypted_summary += f" (and {len(encrypted) - 5} more)"

    return (
        True,
        "COMPLIANT",
        f"Cache is enabled and all method settings have "
        f"cacheDataEncrypted=True ({encrypted_summary}) | {context}",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_service_regions(session, "apigateway")
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            apigw = session.client("apigateway", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            apis = list_rest_apis(apigw)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "apigateway:GetRestApis"),
            })
            continue

        for api in apis:
            api_id   = api.get("id",   "N/A")
            api_name = api.get("name", "N/A")

            try:
                stages = apigw.get_stages(restApiId=api_id).get("item", [])
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region":      region,
                    "ResourceId":  f"{api_name} ({api_id})",
                    "ResourceArn": f"arn:aws:apigateway:{region}::/restapis/{api_id}",
                    "Status":      "SKIPPED",
                    "Evidence":    explain_error(e, "apigateway:GetStages"),
                })
                continue

            for stage in stages:
                stage_name   = stage.get("stageName", "N/A")
                resource_id  = f"{api_name}/{stage_name}"
                resource_arn = (
                    f"arn:aws:apigateway:{region}::/restapis"
                    f"/{api_id}/stages/{stage_name}"
                )

                in_scope, status, evidence = evaluate_stage_cache(
                    stage, api_name
                )

                if in_scope:
                    total_checked += 1
                    if status == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                else:
                    skipped += 1

                results.append({
                    "Region":      region,
                    "ResourceId":  resource_id,
                    "ResourceArn": resource_arn,
                    "Status":      status,
                    "Evidence":    evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"apigw_rest_api_stage_cache_encrypted_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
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

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO STAGES WITH CACHE ENABLED FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (cache-enabled stages only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}  (includes stages with cache disabled)")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()