#!/usr/bin/env python3
"""
Control : Route53 hosted zone is protected by AWS Shield Advanced
Check ID: shield_advanced_protection_in_route53_hosted_zones
Service : AWS Shield Advanced + Amazon Route 53
Scope   : Global (Route 53 is a global service)
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Route53 hosted zone is protected by AWS Shield Advanced"
CHECK_ID     = "shield_advanced_protection_in_route53_hosted_zones"
REGION       = "us-east-1"   # Route 53 and Shield are both global


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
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
# HELPERS
# ==================================================
def list_hosted_zones(r53_client):
    """Return all Route 53 hosted zones (paginated)."""
    zones, marker = [], None
    while True:
        kwargs = {}
        if marker:
            kwargs["Marker"] = marker
        resp   = r53_client.list_hosted_zones(**kwargs)
        zones.extend(resp.get("HostedZones", []))
        if resp.get("IsTruncated"):
            marker = resp.get("NextMarker")
        else:
            break
    return zones


def list_shield_protections(shield_client):
    """
    Return a set of protected resource ARNs.
    Returns None if Shield Advanced is not subscribed.
    """
    protected, token = set(), None
    while True:
        kwargs = {}
        if token:
            kwargs["NextToken"] = token
        try:
            resp  = shield_client.list_protections(**kwargs)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("ResourceNotFoundException", "InvalidOperationException"):
                return None
            raise
        for p in resp.get("Protections", []):
            protected.add(p["ResourceArn"])
        token = resp.get("NextToken")
        if not token:
            break
    return protected


def zone_arn(account_id, zone_id):
    """
    Build the ARN for a Route 53 hosted zone.
    Zone IDs from the API look like /hostedzone/ZXXXXX; strip the prefix.
    """
    bare_id = zone_id.replace("/hostedzone/", "")
    return f"arn:aws:route53:::hostedzone/{bare_id}"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    r53_client    = session.client("route53",  region_name=REGION)
    shield_client = session.client("shield",   region_name=REGION)

    # ── Shield subscription check ───────────────────────────────────────────
    try:
        protected_arns = list_shield_protections(shield_client)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        print(f"[SKIP] Cannot list Shield protections: {code}")
        return results, total_checked, compliant, non_compliant, skipped

    if protected_arns is None:
        print("[SKIP] AWS Shield Advanced is not subscribed in this account.")
        return results, total_checked, compliant, non_compliant, skipped

    # ── Hosted zone enumeration ─────────────────────────────────────────────
    try:
        zones = list_hosted_zones(r53_client)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        skipped += 1
        results.append({
            "Account":     account_id,
            "Region":      "global",
            "ResourceId":  "N/A",
            "ResourceArn": "N/A",
            "Status":      "SKIPPED",
            "Evidence":    f"Could not list Route 53 hosted zones: {code}",
        })
        return results, total_checked, compliant, non_compliant, skipped

    if not zones:
        print("No Route 53 hosted zones found.")
        return results, total_checked, compliant, non_compliant, skipped

    # ── Evaluate each zone ──────────────────────────────────────────────────
    for zone in tqdm(zones, desc="Checking Hosted Zones"):
        total_checked += 1
        zone_id   = zone.get("Id", "N/A")
        zone_name = zone.get("Name", "N/A")
        arn       = zone_arn(account_id, zone_id)

        if arn in protected_arns:
            status   = "COMPLIANT"
            evidence = "Route 53 hosted zone has AWS Shield Advanced protection enabled."
            compliant += 1
        else:
            status   = "NON_COMPLIANT"
            evidence = "Route 53 hosted zone does NOT have AWS Shield Advanced protection."
            non_compliant += 1

        results.append({
            "Account":     account_id,
            "Region":      "global",
            "ResourceId":  zone_name,
            "ResourceArn": arn,
            "Status":      status,
            "Evidence":    evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"{CHECK_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print(f"\n{'='*60}")
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print(f"{'='*60}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Control      : {CONTROL_NAME}")
    print(f"  Account      : {account_id}")
    print(f"  Total Checked: {total_checked}")
    print(f"  Compliant    : {compliant}")
    print(f"  Non-Compliant: {non_compliant}")
    print(f"  Skipped      : {skipped}")
    print(f"  Overall      : {overall}")
    print(f"  CSV          : {filename}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()