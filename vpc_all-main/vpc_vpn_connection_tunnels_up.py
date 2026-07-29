#!/usr/bin/env python3
"""
Control: AWS Site-to-Site VPN connection has both tunnels up.
VgwTelemetry (tunnel status entries, normally 2 per connection) is already
present on the connection object from describe_vpn_connections - no extra
API call needed. Connections in deleted/deleting state are skipped
entirely, since they are not an active resource to hold to this standard.
A connection with only one tunnel up has lost its redundancy even if
traffic is still flowing, which is exactly the failure mode this control
is meant to catch before it becomes a full outage.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Site-To-Site VPN Connection Has Both Tunnels Up"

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
        "UnauthorizedOperation": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "RequestLimitExceeded": "Throttled by AWS API - request rate exceeded",
        "InvalidVpnConnectionID.NotFound": "VPN connection not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def get_name_tag(resource):
    for tag in resource.get("Tags", []):
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def evaluate_vpn_connection(conn):
    """Return (status, evidence) for one VPN connection's tunnel status."""
    telemetry = conn.get("VgwTelemetry", [])

    if not telemetry:
        return "NON_COMPLIANT", "No tunnel telemetry reported for this connection"

    tunnel_statuses = [(t.get("OutsideIpAddress", "unknown"), t.get("Status", "UNKNOWN")) for t in telemetry]
    down_tunnels = [ip for ip, status in tunnel_statuses if status != "UP"]

    if not down_tunnels:
        ips = ", ".join(ip for ip, _ in tunnel_statuses)
        return "COMPLIANT", f"All {len(tunnel_statuses)} tunnel(s) are UP ({ips})"

    summary = ", ".join(f"{ip}={status}" for ip, status in tunnel_statuses)
    return "NON_COMPLIANT", f"{len(down_tunnels)} of {len(tunnel_statuses)} tunnel(s) are not UP ({summary})"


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
            client = session.client("ec2", region_name=region)
            connections = client.describe_vpn_connections().get("VpnConnections", [])
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "EC2 endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "VpnConnectionId": "N/A", "VpnConnectionName": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "VpnConnectionId": "N/A", "VpnConnectionName": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for conn in tqdm(connections, desc=f"  {region}", leave=False):
            state = conn.get("State", "unknown")
            if state in ("deleted", "deleting"):
                continue  # not counted - not an active resource

            total_checked += 1
            conn_id = conn.get("VpnConnectionId", "N/A")
            conn_name = get_name_tag(conn) or "N/A"

            try:
                status, evidence = evaluate_vpn_connection(conn)
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate VPN connection: {e}"
                skipped += 1

            results.append({
                "Region": region, "VpnConnectionId": conn_id, "VpnConnectionName": conn_name,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"vpn_tunnels_up_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "VpnConnectionId", "VpnConnectionName", "Status", "Evidence"]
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