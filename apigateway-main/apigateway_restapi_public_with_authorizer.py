#!/usr/bin/env python3
"""
Control: API Gateway REST API with a public endpoint has an authorizer
configured.

PRIVATE-only APIs are out of scope (network-level restriction already
applies) and are marked SKIPPED rather than evaluated. For public
(EDGE/REGIONAL) APIs, get_resources(embed=["methods"]) returns every
method's authorizationType inline, avoiding a separate get_method call per
method. OPTIONS methods are excluded since they are routinely NONE for CORS
preflight and are not a meaningful signal. If no method (other than
OPTIONS) has an authorizationType other than NONE, the API is
NON_COMPLIANT - and the evidence distinguishes "authorizer(s) exist but are
not attached to any method" from "no authorizer exists at all", since those
point to different fixes.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "API Gateway Public REST API Has An Authorizer Configured"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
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
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "TooManyRequestsException": "Throttled by AWS API - request rate exceeded",
        "NotFoundException": "REST API not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def build_api_arn(region, account_id, api_id):
    return f"arn:aws:apigateway:{region}::/restapis/{api_id}"


def is_public_api(api):
    types = api.get("endpointConfiguration", {}).get("types", [])
    return any(t in ("EDGE", "REGIONAL") for t in types)


def evaluate_public_api(client, api_id):
    """Return (status, evidence) for one public REST API's authorizer coverage."""
    try:
        authorizers = client.get_authorizers(restApiId=api_id).get("items", [])
    except ClientError:
        authorizers = None  # unknown, but method-level check can still proceed

    resources = []
    for page in client.get_paginator("get_resources").paginate(restApiId=api_id, embed=["methods"]):
        resources.extend(page.get("items", []))

    protected = []
    unprotected = []
    for res in resources:
        path = res.get("path", "/")
        for http_method, method_info in (res.get("resourceMethods") or {}).items():
            if http_method == "OPTIONS":
                continue
            auth_type = (method_info or {}).get("authorizationType", "NONE")
            label = f"{http_method} {path}"
            if auth_type and auth_type != "NONE":
                protected.append(f"{label} ({auth_type})")
            else:
                unprotected.append(label)

    if protected:
        return "COMPLIANT", f"{len(protected)} method(s) require authorization: {', '.join(protected[:5])}" + (" ..." if len(protected) > 5 else "")

    authorizer_count = len(authorizers) if authorizers is not None else "unknown"
    if authorizers:
        return "NON_COMPLIANT", (
            f"{authorizer_count} authorizer(s) defined on this API but not applied to any method - "
            f"all {len(unprotected)} method(s) have authorizationType=NONE"
        )

    return "NON_COMPLIANT", f"No authorizer configured; all {len(unprotected)} method(s) have authorizationType=NONE"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("apigateway", region_name=region)
            apis = []
            for page in client.get_paginator("get_rest_apis").paginate():
                apis.extend(page.get("items", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "API Gateway endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "ApiName": "N/A", "ApiArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "ApiName": "N/A", "ApiArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for api in tqdm(apis, desc=f"  {region}", leave=False):
            api_id = api.get("id", "N/A")
            api_name = api.get("name", "N/A")
            api_arn = build_api_arn(region, account_id, api_id)

            if not is_public_api(api):
                results.append({
                    "Region": region, "ApiName": api_name, "ApiArn": api_arn,
                    "Status": "SKIPPED", "Evidence": "Endpoint is PRIVATE - control not applicable",
                })
                continue

            total_checked += 1
            try:
                status, evidence = evaluate_public_api(client, api_id)
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            except ClientError as e:
                _, reason = classify_error(e)
                status = "SKIPPED"
                evidence = f"Could not evaluate API resources/methods: {reason}"
                skipped += 1
                total_checked -= 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate API: {e}"
                skipped += 1
                total_checked -= 1

            results.append({
                "Region": region, "ApiName": api_name, "ApiArn": api_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"apigateway_public_authorizer_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ApiName", "ApiArn", "Status", "Evidence"]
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
        regions = get_regions(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()