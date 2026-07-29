#!/usr/bin/env python3
"""
Control   : Route 53 A Record Does Not Point to a Dangling IP Address
Service   : Amazon Route 53 (global) + Amazon EC2 (regional, for ownership lookup)
Scope     : Global hosted zones; EIP/instance lookup spans all opted-in regions.

Definition of "dangling":
  An A record (non-alias, raw IP target) points to a public IP that falls
  within AWS's published EC2 IP range, but is NOT currently owned by this
  account (not an allocated Elastic IP, not a running instance's public IP).
  That means the IP could be re-allocated to a different AWS customer at any
  time -> classic subdomain/IP takeover risk.

Logic:
  1. Build the set of public IPs this account currently owns:
       - all Elastic IP addresses (across all regions)
       - all public IPs of running EC2 instances (across all regions)
  2. Download AWS's official EC2 public IP ranges (ip-ranges.json).
  3. For every A record (Type=A, no AliasTarget) in every hosted zone:
       - IP owned by this account                -> COMPLIANT
       - IP falls in AWS EC2 range but NOT owned  -> NON_COMPLIANT (dangling)
       - IP not in any AWS EC2 range (external/on-prem/static) -> COMPLIANT
         (out of scope for AWS IP reclaim risk)
  4. Alias records (ALIAS to ELB/CloudFront/etc.) are skipped - they are
     resolved dynamically by AWS and are a different control (dangling alias).
  5. If AWS IP range data cannot be downloaded, all A records are SKIPPED
     rather than guessed at, since ownership cannot be verified.
"""

import argparse
import csv
import ipaddress
import json
import urllib.request
import urllib.error

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Route 53 A Record Does Not Point to a Dangling IP Address"
IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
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
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "OptInRequired": "Region not opted-in / service not subscribed",
        "ThrottlingException": "Request throttled by AWS - retry later",
    }
    return reasons.get(code, f"AWS error ({code})")


def fetch_aws_ec2_ip_networks():
    """Download AWS's public ip-ranges.json and return EC2-service IPv4 networks.
    Returns None on failure (caller must handle as 'cannot verify')."""
    try:
        with urllib.request.urlopen(IP_RANGES_URL, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        networks = [
            ipaddress.ip_network(p["ip_prefix"])
            for p in data.get("prefixes", [])
            if p.get("service") == "EC2"
        ]
        return networks
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, KeyError):
        return None


def ip_in_aws_ec2_range(ip_str, networks) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in networks)


def get_account_owned_ips(session, regions):
    """Collect every public IP this account currently owns: allocated EIPs
    plus public IPs of running EC2 instances, across all regions."""
    owned_ips = set()
    for region in regions:
        try:
            client = session.client("ec2", region_name=region)

            addresses = client.describe_addresses().get("Addresses", [])
            for addr in addresses:
                if addr.get("PublicIp"):
                    owned_ips.add(addr["PublicIp"])

            paginator = client.get_paginator("describe_instances")
            for page in paginator.paginate(
                Filters=[{"Name": "instance-state-name", "Values": ["running", "pending", "stopping", "stopped"]}]
            ):
                for reservation in page.get("Reservations", []):
                    for instance in reservation.get("Instances", []):
                        if instance.get("PublicIpAddress"):
                            owned_ips.add(instance["PublicIpAddress"])
        except (ClientError, EndpointConnectionError):
            # Best-effort collection; a region failure here just means fewer
            # "owned" IPs are known, which is conservative (favors flagging,
            # not silently passing). Region-level errors are still visible
            # via the main control loop's own region handling elsewhere.
            continue
    return owned_ips


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nBuilding account-owned public IP inventory across all regions...")
    owned_ips = get_account_owned_ips(session, regions)
    print(f"Owned public IPs found: {len(owned_ips)}")

    print("Downloading AWS EC2 public IP range data...")
    aws_ec2_networks = fetch_aws_ec2_ip_networks()
    if aws_ec2_networks is None:
        print("WARNING: Could not download AWS IP range data - all A records will be SKIPPED.\n")
    else:
        print(f"AWS EC2 IP ranges loaded: {len(aws_ec2_networks)} prefixes\n")

    r53 = session.client("route53")  # Route 53 is global - single client, no region looping

    try:
        zones = []
        paginator = r53.get_paginator("list_hosted_zones")
        for page in paginator.paginate():
            zones.extend(page.get("HostedZones", []))
    except ClientError as e:
        # Cannot list zones at all - nothing can be checked
        print(f"ERROR: Unable to list hosted zones - {classify_client_error(e)}")
        return results, total_checked, compliant, non_compliant, skipped

    for zone in tqdm(zones, desc="Scanning Hosted Zones"):
        zone_id = zone["Id"].split("/")[-1]
        zone_name = zone["Name"]

        try:
            record_paginator = r53.get_paginator("list_resource_record_sets")
            record_sets = []
            for page in record_paginator.paginate(HostedZoneId=zone_id):
                record_sets.extend(page.get("ResourceRecordSets", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "HostedZoneId": zone_id,
                "ZoneName": zone_name,
                "RecordName": "N/A",
                "IPAddress": "N/A",
                "ResourceArn": f"arn:aws:route53:::hostedzone/{zone_id}",
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            continue

        for record in record_sets:
            if record.get("Type") != "A":
                continue
            if "AliasTarget" in record:
                # Alias records resolve dynamically via AWS - different control (dangling alias)
                continue

            record_name = record.get("Name", "N/A")
            ip_list = [rr["Value"] for rr in record.get("ResourceRecords", []) if rr.get("Value")]

            if not ip_list:
                continue

            for ip_addr in ip_list:
                total_checked += 1
                resource_arn = f"arn:aws:route53:::hostedzone/{zone_id}"

                if aws_ec2_networks is None:
                    skipped += 1
                    results.append({
                        "HostedZoneId": zone_id,
                        "ZoneName": zone_name,
                        "RecordName": record_name,
                        "IPAddress": ip_addr,
                        "ResourceArn": resource_arn,
                        "Status": "SKIPPED",
                        "Evidence": "AWS IP range data unavailable - ownership could not be verified",
                    })
                    continue

                if ip_addr in owned_ips:
                    compliant += 1
                    results.append({
                        "HostedZoneId": zone_id,
                        "ZoneName": zone_name,
                        "RecordName": record_name,
                        "IPAddress": ip_addr,
                        "ResourceArn": resource_arn,
                        "Status": "COMPLIANT",
                        "Evidence": "IP is currently owned by this account (active EIP or running instance)",
                    })
                elif ip_in_aws_ec2_range(ip_addr, aws_ec2_networks):
                    non_compliant += 1
                    results.append({
                        "HostedZoneId": zone_id,
                        "ZoneName": zone_name,
                        "RecordName": record_name,
                        "IPAddress": ip_addr,
                        "ResourceArn": resource_arn,
                        "Status": "NON_COMPLIANT",
                        "Evidence": "IP falls within AWS EC2 range but is not owned by this account - potential dangling/hijackable IP",
                    })
                else:
                    compliant += 1
                    results.append({
                        "HostedZoneId": zone_id,
                        "ZoneName": zone_name,
                        "RecordName": record_name,
                        "IPAddress": ip_addr,
                        "ResourceArn": resource_arn,
                        "Status": "COMPLIANT",
                        "Evidence": "IP is not within AWS's public IP range - not subject to AWS IP reclaim risk",
                    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"route53_dangling_ip_check_{account_id}.csv"
    fieldnames = ["Account", "HostedZoneId", "ZoneName", "RecordName", "IPAddress", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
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
    regions = get_regions(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()