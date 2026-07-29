#!/usr/bin/env python3
"""
Check ID : ec2_securitygroup_allow_wide_open_public_ipv4
Title    : Security group has no ingress or egress rules with public IPv4 CIDR ranges from /1 to /23

Standalone compliance check script. Scans all enabled AWS regions
(unless the resource is global) and reports COMPLIANT / NON_COMPLIANT /
SKIPPED per resource, then writes a CSV and prints a standard summary.
"""

import argparse
import base64
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_ID = "ec2_securitygroup_allow_wide_open_public_ipv4"
CONTROL_TITLE = "Security group has no ingress or egress rules with public IPv4 CIDR ranges from /1 to /23"


# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    """Assume the given role if provided, otherwise fall back to default creds."""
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
    """All enabled regions: opted-in + opt-in-not-required (standard region set)."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# ERROR HANDLING (compact, but classified -- not raw dumps)
# ==================================================

def classify_error(e, context=""):
    """
    Turn a ClientError into a short, human-readable SKIPPED reason.
    Keeps error handling to one place instead of duplicating try/except logic.
    """
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        reason = "Access denied"
    elif code in ("AuthFailure", "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException"):
        reason = "Auth/credential failure"
    elif code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        reason = "API throttled"
    elif code in ("OptInRequired", "UnsupportedOperation", "InvalidAction"):
        reason = "Unsupported / not opted into region"
    else:
        reason = code
    return f"SKIPPED - {reason}" + (f" ({context})" if context else "")


# ==================================================
# HELPERS
# ==================================================

MIN_PREFIX = 1   # /1  (broadest, excludes /0 which has its own dedicated checks)
MAX_PREFIX = 23  # /23 (narrowest range still considered "wide open")


def cidr_prefix_len(cidr_ip):
    """Return the integer prefix length of an IPv4 CIDR string, or None if malformed."""
    try:
        return int(cidr_ip.split("/")[1])
    except (IndexError, ValueError, AttributeError):
        return None


def is_public_ipv4(cidr_ip):
    """Best-effort check that the CIDR's base address is a public (non-RFC1918, non-loopback) IPv4 address."""
    try:
        octets = [int(o) for o in cidr_ip.split("/")[0].split(".")]
        if len(octets) != 4:
            return False
    except ValueError:
        return False

    first, second = octets[0], octets[1]
    if first == 10:
        return False
    if first == 172 and 16 <= second <= 31:
        return False
    if first == 192 and second == 168:
        return False
    if first == 127:
        return False
    if first == 169 and second == 254:
        return False
    return True


def find_wide_open_rule(permissions, direction):
    """Scan a list of IpPermissions/IpPermissionsEgress for a public IPv4 CIDR with prefix /1-/23."""
    for perm in permissions:
        for r in perm.get("IpRanges", []):
            cidr = r.get("CidrIp", "")
            prefix = cidr_prefix_len(cidr)
            if prefix is None:
                continue
            if MIN_PREFIX <= prefix <= MAX_PREFIX and is_public_ipv4(cidr):
                proto = perm.get("IpProtocol")
                fp, tp = perm.get("FromPort"), perm.get("ToPort")
                return f"{direction} rule ({proto} {fp}-{tp}) allows public IPv4 range {cidr}"
    return None


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("ec2", region_name=region)
            sgs = []
            paginator = client.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                sgs.extend(page.get("SecurityGroups", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id, "Region": region, "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED",
                "Evidence": classify_error(e, "describe_security_groups"),
            })
            continue

        for sg in sgs:
            sg_id = sg.get("GroupId", "N/A")
            sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"
            total_checked += 1

            evidence = (
                find_wide_open_rule(sg.get("IpPermissions", []), "Ingress")
                or find_wide_open_rule(sg.get("IpPermissionsEgress", []), "Egress")
            )

            if evidence:
                non_compliant += 1
                status = "NON_COMPLIANT"
            else:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"No ingress/egress rule uses a public IPv4 CIDR between /{MIN_PREFIX} and /{MAX_PREFIX}"

            results.append({
                "Account": account_id, "Region": region, "ResourceId": sg_id,
                "ResourceArn": sg_arn, "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CONTROL_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow(row)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_TITLE)
    parser.add_argument("-R", "--role-arn", dest="role_arn", default=None,
                         help="IAM role ARN to assume (optional)")
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"[FATAL] Could not authenticate: {e}")
        sys.exit(1)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)
    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_ID}")
    print(f"TITLE   : {CONTROL_TITLE}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file} generated")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
