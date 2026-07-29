#!/usr/bin/env python3
"""
Check ID : ec2_networkacl_allow_ingress_tcp_port_3389
Title    : Network ACL does not allow ingress from the Internet to TCP port 3389 (RDP)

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

CONTROL_ID = "ec2_networkacl_allow_ingress_tcp_port_3389"
CONTROL_TITLE = "Network ACL does not allow ingress from the Internet to TCP port 3389 (RDP)"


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

TARGET_PORT = 3389
PORT_LABEL = "TCP port 3389 (RDP)"

# NACL entries use IANA protocol numbers as strings: "-1"=all, "6"=TCP, "17"=UDP
TCP_PROTOCOL_NUMBER = "6"
ALL_PROTOCOLS_NUMBER = "-1"


def nacl_entry_allows_port(entry, port):
    if entry.get("Egress", False):
        return False, None
    if entry.get("RuleAction") != "allow":
        return False, None

    cidr = entry.get("CidrBlock")
    ipv6_cidr = entry.get("Ipv6CidrBlock")
    is_open_cidr = cidr == "0.0.0.0/0" or ipv6_cidr == "::/0"
    if not is_open_cidr:
        return False, None

    protocol = entry.get("Protocol")
    if protocol not in (TCP_PROTOCOL_NUMBER, ALL_PROTOCOLS_NUMBER):
        return False, None

    if protocol == ALL_PROTOCOLS_NUMBER:
        in_range = True
    else:
        port_range = entry.get("PortRange", {})
        from_port = port_range.get("From")
        to_port = port_range.get("To")
        in_range = from_port is not None and to_port is not None and from_port <= port <= to_port

    if in_range:
        src = cidr or ipv6_cidr
        return True, f"Rule #{entry.get('RuleNumber')} ALLOW {PORT_LABEL} from {src}"
    return False, None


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
            nacls = []
            paginator = client.get_paginator("describe_network_acls")
            for page in paginator.paginate():
                nacls.extend(page.get("NetworkAcls", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id, "Region": region, "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED",
                "Evidence": classify_error(e, "describe_network_acls"),
            })
            continue

        for nacl in nacls:
            nacl_id = nacl.get("NetworkAclId", "N/A")
            nacl_arn = f"arn:aws:ec2:{region}:{account_id}:network-acl/{nacl_id}"
            total_checked += 1

            flagged_evidence = None
            for entry in nacl.get("Entries", []):
                allows, evidence = nacl_entry_allows_port(entry, TARGET_PORT)
                if allows:
                    flagged_evidence = evidence
                    break

            if flagged_evidence:
                non_compliant += 1
                status = "NON_COMPLIANT"
                evidence = flagged_evidence
            else:
                compliant += 1
                status = "COMPLIANT"
                evidence = f"No ingress entry allows {PORT_LABEL} from 0.0.0.0/0 or ::/0"

            results.append({
                "Account": account_id, "Region": region, "ResourceId": nacl_id,
                "ResourceArn": nacl_arn, "Status": status, "Evidence": evidence,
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
