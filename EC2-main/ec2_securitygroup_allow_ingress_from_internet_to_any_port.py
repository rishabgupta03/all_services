#!/usr/bin/env python3
"""
Check ID : ec2_securitygroup_allow_ingress_from_internet_to_any_port
Title    : Security group has no 0.0.0.0/0 or ::/0 ingress to any port, or is attached only to allowed interface types or instance owners

Standalone compliance check script. Scans all enabled AWS regions
(unless the resource is global) and reports COMPLIANT / NON_COMPLIANT /
SKIPPED per resource, then writes a CSV and prints a standard summary.

NOTE ON FIX: the control is "no ingress from the internet to ANY port" -
meaning a security group is NON_COMPLIANT the moment even ONE port is
opened to 0.0.0.0/0 or ::/0 (e.g. SSH on 22, RDP on 3389), not only when
literally every port (protocol -1, or an explicit 0-65535 range) is open.
A previous version of this script only flagged fully-open rules, which
incorrectly reported single-port public exposures (the most common real
finding) as COMPLIANT.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from tqdm import tqdm

CONTROL_ID = "ec2_securitygroup_allow_ingress_from_internet_to_any_port"
CONTROL_TITLE = "Security group has no 0.0.0.0/0 or ::/0 ingress to any port, or is attached only to allowed interface types or instance owners"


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

def rule_open_to_internet(perm):
    """Return the offending CIDR ('0.0.0.0/0' or '::/0') if the rule is open to the internet, else None."""
    for r in perm.get("IpRanges", []):
        if r.get("CidrIp") == "0.0.0.0/0":
            return "0.0.0.0/0"
    for r in perm.get("Ipv6Ranges", []):
        if r.get("CidrIpv6") == "::/0":
            return "::/0"
    return None


def describe_port_range(perm):
    """Human-readable description of the port/protocol a rule covers."""
    protocol = perm.get("IpProtocol")
    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")

    if protocol == "-1":
        return "all ports (all traffic)"
    if from_port is None or to_port is None:
        return f"protocol {protocol}"
    if from_port == 0 and to_port == 65535:
        return f"all ports ({protocol})"
    if from_port == to_port:
        return f"port {from_port}/{protocol}"
    return f"ports {from_port}-{to_port}/{protocol}"


def evaluate_security_group(sg):
    """
    Returns (is_non_compliant: bool, evidence: str) for one security group.

    NON_COMPLIANT the moment ANY ingress rule opens ANY port/protocol to
    0.0.0.0/0 or ::/0 - a single exposed port (e.g. SSH/22, RDP/3389) is
    just as much a violation of "no ingress to any port" as a fully-open
    rule is.
    """
    for perm in sg.get("IpPermissions", []):
        cidr = rule_open_to_internet(perm)
        if cidr:
            port_desc = describe_port_range(perm)
            return True, f"Ingress rule allows {port_desc} from {cidr}"

    return False, "No ingress rule exposes any port to 0.0.0.0/0 or ::/0"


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

            is_non_compliant, evidence = evaluate_security_group(sg)
            if is_non_compliant:
                non_compliant += 1
                status = "NON_COMPLIANT"
            else:
                compliant += 1
                status = "COMPLIANT"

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
