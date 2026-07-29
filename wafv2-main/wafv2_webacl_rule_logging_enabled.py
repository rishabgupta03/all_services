#!/usr/bin/env python3
"""
Control : wafv2_webacl_rule_logging_enabled
Service : WAFv2
Logic   : A WebACL is NON_COMPLIANT unless the WebACL itself AND every
          individual rule inside it have CloudWatch metrics visibility
          (VisibilityConfig.CloudWatchMetricsEnabled) turned on. A WebACL
          with zero rules is treated as NON_COMPLIANT (nothing to log at
          rule level). Checked for both REGIONAL and CLOUDFRONT scope.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "wafv2_webacl_rule_logging_enabled"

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
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    code = e.response["Error"]["Code"]
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"Access denied ({code})"
    if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
        return f"Auth error ({code})"
    if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
        return f"Throttled ({code})"
    return f"Error: {code}"


def add_row(results, account_id, region_label, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region_label,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_web_acls(client, scope):
    acls, next_marker = [], None
    while True:
        kwargs = {"Scope": scope}
        if next_marker:
            kwargs["NextMarker"] = next_marker
        resp = client.list_web_acls(**kwargs)
        acls.extend(resp.get("WebACLs", []))
        next_marker = resp.get("NextMarker")
        if not next_marker:
            break
    return acls


def evaluate_scope(client, scope, region_label, account_id, results, counters):
    try:
        acls = list_web_acls(client, scope)
    except ClientError as e:
        counters["skipped"] += 1
        add_row(results, account_id, region_label, "N/A", "N/A", "SKIPPED", classify_error(e))
        return

    for acl in acls:
        name, acl_id, arn = acl["Name"], acl["Id"], acl["ARN"]
        counters["total_checked"] += 1

        try:
            detail = client.get_web_acl(Name=name, Scope=scope, Id=acl_id)["WebACL"]
            webacl_metrics_on = detail.get("VisibilityConfig", {}).get("CloudWatchMetricsEnabled", False)
            rules = detail.get("Rules", [])

            rules_without_logging = [
                r["Name"] for r in rules
                if not r.get("VisibilityConfig", {}).get("CloudWatchMetricsEnabled", False)
            ]

            if not rules:
                status = "NON_COMPLIANT"
                evidence = "WebACL has no rules to enable rule-level logging on"
                counters["non_compliant"] += 1
            elif webacl_metrics_on and not rules_without_logging:
                status = "COMPLIANT"
                evidence = f"WebACL and all {len(rules)} rule(s) have CloudWatch metrics enabled"
                counters["compliant"] += 1
            else:
                status = "NON_COMPLIANT"
                evidence = (f"WebACL metrics enabled={webacl_metrics_on}; "
                            f"rules without metrics: {rules_without_logging or 'none'}")
                counters["non_compliant"] += 1

        except ClientError as e:
            counters["total_checked"] -= 1
            counters["skipped"] += 1
            status, evidence = "SKIPPED", classify_error(e)

        add_row(results, account_id, region_label, name, arn, status, evidence)


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    counters = {"total_checked": 0, "compliant": 0, "non_compliant": 0, "skipped": 0}

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions (REGIONAL scope)"):
        try:
            client = session.client("wafv2", region_name=region)
        except ClientError as e:
            counters["skipped"] += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue
        evaluate_scope(client, "REGIONAL", region, account_id, results, counters)

    print("\nChecking global CLOUDFRONT scope (us-east-1)\n")
    try:
        cf_client = session.client("wafv2", region_name="us-east-1")
        evaluate_scope(cf_client, "CLOUDFRONT", "global(CLOUDFRONT)", account_id, results, counters)
    except ClientError as e:
        counters["skipped"] += 1
        add_row(results, account_id, "global(CLOUDFRONT)", "N/A", "N/A", "SKIPPED", classify_error(e))

    return (results, counters["total_checked"], counters["compliant"],
            counters["non_compliant"], counters["skipped"])


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
