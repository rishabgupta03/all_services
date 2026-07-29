#!/usr/bin/env python3
"""
Control     : API Gateway REST API has an authorizer at API level or all
              methods are authorized
Description : For every enabled region, lists all API Gateway REST APIs
              (V1) and checks each one against two conditions:

              Option A - API has at least one authorizer resource defined
                         (get_authorizers returns non-empty).
                         COMPLIANT immediately - an authorizer exists
                         to protect the API.

              Option B - No authorizer defined, but EVERY method across
                         every resource has authorizationType != "NONE".
                         COMPLIANT - all methods individually protected
                         via AWS_IAM, CUSTOM, or COGNITO_USER_POOLS.

              NON_COMPLIANT - No authorizer AND at least one method has
                              authorizationType "NONE". Evidence names
                              every unprotected method+path combination
                              so the fix is immediately actionable.

              API efficiency: get_resources is called with
              embed=["methods"] which returns full method details
              including authorizationType in a single paginated call -
              no per-method get_method call needed.

              Note: OPTIONS methods set to NONE are intentionally common
              for CORS preflight. They are still flagged here since the
              control requires ALL methods to be authorized. The evidence
              labels OPTIONS findings so they can be reviewed separately.
"""

import argparse
import csv

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = (
    "API Gateway REST API Has An Authorizer At API Level "
    "Or All Methods Are Authorized"
)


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


def list_authorizers(apigw_client, api_id):
    """Returns all authorizers for a REST API."""
    try:
        response = apigw_client.get_authorizers(restApiId=api_id)
        return response.get("items", [])
    except (ClientError, BotoCoreError):
        return []


def list_resources_with_methods(apigw_client, api_id):
    """
    Paginate get_resources with embed=["methods"] so each resource
    includes full method details (authorizationType etc.) in one call.
    Avoids a separate get_method call per method.
    """
    resources = []
    paginator = apigw_client.get_paginator("get_resources")
    for page in paginator.paginate(
        restApiId=api_id,
        embed=["methods"],
    ):
        resources.extend(page.get("items", []))
    return resources


def evaluate_api(apigw_client, api_id, api_name):
    """
    Returns (status: str, evidence: str).

    Option A: authorizer exists → COMPLIANT immediately.
    Option B: no authorizer but all methods protected → COMPLIANT.
    Otherwise → NON_COMPLIANT naming every unprotected method+path.
    """
    # Option A - check for authorizers
    authorizers = list_authorizers(apigw_client, api_id)
    if authorizers:
        auth_names = ", ".join(
            f"'{a.get('name', a.get('id', 'unnamed'))}' ({a.get('type', 'unknown')})"
            for a in authorizers
        )
        return (
            "COMPLIANT",
            f"API has {len(authorizers)} authorizer(s) defined: {auth_names}",
        )

    # Option B - check all method authorization types
    try:
        resources = list_resources_with_methods(apigw_client, api_id)
    except (ClientError, BotoCoreError) as e:
        return (
            "SKIPPED",
            f"Could not retrieve resources - {explain_error(e, 'apigateway:GetResources')}",
        )

    unauthorized = []
    total_methods = 0

    for resource in resources:
        path    = resource.get("path", "?")
        methods = resource.get("resourceMethods") or {}

        for http_method, method_detail in methods.items():
            total_methods += 1
            auth_type = (method_detail or {}).get("authorizationType", "NONE")
            if auth_type == "NONE":
                label = " (CORS preflight)" if http_method == "OPTIONS" else ""
                unauthorized.append(f"{http_method} {path}{label}")

    if total_methods == 0:
        return (
            "SKIPPED",
            "No methods defined on this API - nothing to evaluate",
        )

    if unauthorized:
        # Cap display at 10 to keep evidence readable
        shown   = unauthorized[:10]
        extra   = len(unauthorized) - 10
        display = "; ".join(shown)
        if extra > 0:
            display += f" (and {extra} more)"
        return (
            "NON_COMPLIANT",
            f"No authorizer defined and {len(unauthorized)} of "
            f"{total_methods} method(s) have authorizationType NONE: "
            f"{display}",
        )

    return (
        "COMPLIANT",
        f"No authorizer defined but all {total_methods} method(s) have "
        f"authorization configured (AWS_IAM, CUSTOM, or COGNITO_USER_POOLS)",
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
            api_arn  = (
                f"arn:aws:apigateway:{region}::/restapis/{api_id}"
            )

            status, evidence = evaluate_api(apigw, api_id, api_name)

            if status == "SKIPPED":
                skipped += 1
            else:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  f"{api_name} ({api_id})",
                "ResourceArn": api_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"apigw_rest_api_authorizer_or_all_methods_authorized_{account_id}.csv"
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
        overall = "NO REST APIS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()