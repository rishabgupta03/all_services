#!/usr/bin/env python3
"""
Control   : AWS WAF Classic Regional - Web ACL has at least one rule or rule group
Service   : waf-regional (Classic, regional)
Logic     : For every WAF Classic Regional Web ACL in every enabled region,
            confirm it has at least one associated Rule or Rule Group attached.
            A Web ACL with zero rules/rule groups only applies its default
            action to all traffic -> provides no real filtering -> NON_COMPLIANT.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "WAF Classic Regional - Web ACL has at least one rule or rule group"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")["Credentials"]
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
    """Return (code, human-readable reason) for a ClientError. Keeps error
    handling compact instead of a large if/else block at every call site."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient permissions",
        "WAFNonexistentItemException": "Resource not found / already deleted",
        "WAFInternalErrorException": "AWS WAF internal error",
        "ThrottlingException": "Request throttled by AWS WAF",
        "UnrecognizedClientException": "Auth/credential issue",
        "OptInRequired": "Service not enabled / opted-in for this account",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def list_web_acls(client):
    """Manual marker-based pagination - waf-regional has no boto3 paginator."""
    web_acls, marker = [], None
    while True:
        kwargs = {"Limit": 100}
        if marker:
            kwargs["NextMarker"] = marker
        resp = client.list_web_acls(**kwargs)
        web_acls.extend(resp.get("WebACLs", []))
        marker = resp.get("NextMarker")
        if not marker:
            break
    return web_acls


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
            client = session.client("waf-regional", region_name=region)
            web_acls = list_web_acls(client)
        except ClientError as e:
            code, reason = classify_error(e)
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": f"Region-level failure: {reason}",
            })
            continue

        if not web_acls:
            continue  # nothing to evaluate in this region

        for acl in web_acls:
            web_acl_id = acl.get("WebACLId")
            web_acl_name = acl.get("Name", "N/A")
            arn = f"arn:aws:waf-regional:{region}:{account_id}:webacl/{web_acl_id}"
            total_checked += 1
            try:
                detail = client.get_web_acl(WebACLId=web_acl_id)["WebACL"]
                rules = detail.get("Rules", [])
                if len(rules) > 0:
                    rule_count = sum(1 for r in rules if r.get("Type", "REGULAR") == "REGULAR")
                    group_count = sum(1 for r in rules if r.get("Type") == "GROUP")
                    status = "COMPLIANT"
                    evidence = f"Web ACL has {rule_count} rule(s) and {group_count} rule group(s)"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    evidence = "Web ACL has 0 rules and 0 rule groups - only default action applies"
                    non_compliant += 1
            except ClientError as e:
                code, reason = classify_error(e)
                status, evidence = "SKIPPED", reason
                skipped += 1
                total_checked -= 1  # skipped items are not "checked"

            results.append({
                "Region": region,
                "ResourceId": f"{web_acl_id} ({web_acl_name})",
                "ResourceArn": arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"waf_classic_regional_webacl_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"])
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("====================================================")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall Status: {overall}")
    print(f"CSV Report    : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()