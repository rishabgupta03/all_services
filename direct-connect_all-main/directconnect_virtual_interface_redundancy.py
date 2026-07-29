#!/usr/bin/env python3
"""
Control: Direct Connect Gateway or Virtual Private Gateway Has At Least
Two Virtual Interfaces On Different Direct Connect Connections
------------------------------------------------------------------------
Direct Connect is a REGIONAL service - scanned across every opted-in
region.

Like the "connections span at least two locations" control, compliance
here is NOT evaluated per raw API resource - it's evaluated per GATEWAY
(a Virtual Private Gateway or a Direct Connect Gateway), based on the
set of virtual interfaces (VIFs) attached to it.

describe_virtual_interfaces() (no paginator support) returns every VIF
in the region. Each private/transit VIF attaches to EXACTLY ONE of:
  - a Virtual Private Gateway, via virtualGatewayId
  - a Direct Connect Gateway, via directConnectGatewayId
Public VIFs have neither and are out of scope for this control - they
don't attach to a gateway at all.

CAVEAT (scope, not a bug): this evaluates redundancy WITHIN a single
region, since VIFs are regional resources. A Direct Connect Gateway can
be attached to VIFs from connections in different regions for
cross-region redundancy - this script does not aggregate a gateway's
VIFs across regions before judging it; it only checks whether a gateway
has multi-connection redundancy inside the region being scanned. If the
intended control requires cross-region aggregation per gateway, this
would need a second pass across all regions' results before the final
per-gateway verdict is produced.

Compliant     -> gateway's active VIFs span 2+ distinct connectionId's
Non-compliant -> gateway has only 1 VIF, or all its VIFs share the same
                  connectionId (no connection-level redundancy)
Skipped       -> the API call itself failed (access denied, throttling,
                  etc.)
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = (
    "Direct Connect Gateway or Virtual Private Gateway Has At Least Two "
    "Virtual Interfaces On Different Direct Connect Connections"
)
MIN_CONNECTIONS_THRESHOLD = 2
INACTIVE_VIF_STATES = {"deleted", "deleting", "rejected"}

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
            aws_session_token=creds["SessionToken"]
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
def classify_error(e: ClientError) -> str:
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Auth/token issue - unable to authenticate",
        "ExpiredToken": "Session token expired",
        "DirectConnectServerException": "Direct Connect service error - skipped",
        "DirectConnectClientException": "Direct Connect request error - skipped",
        "ThrottlingException": "Throttled by AWS API - skipped",
        "TooManyRequestsException": "Throttled by AWS API - skipped",
        "InvalidClientTokenId": "Invalid credentials",
    }
    return reasons.get(code, f"Skipped due to error [{code}]")


def group_vifs_by_gateway(virtual_interfaces: list):
    """
    Groups active private/transit VIFs by their attached gateway.
    Returns dict keyed by (gateway_type, gateway_id) -> list of VIFs.
    Public VIFs (no gateway attachment) are excluded entirely.
    """
    groups = {}

    for vif in virtual_interfaces:
        state = vif.get("virtualInterfaceState", "")
        if state in INACTIVE_VIF_STATES:
            continue

        vgw_id = vif.get("virtualGatewayId", "")
        dxgw_id = vif.get("directConnectGatewayId", "")

        if vgw_id:
            key = ("VirtualPrivateGateway", vgw_id)
        elif dxgw_id:
            key = ("DirectConnectGateway", dxgw_id)
        else:
            continue  # public VIF, not applicable to this control

        groups.setdefault(key, []).append(vif)

    return groups


def evaluate_gateway(vifs: list):
    """
    Returns (status, evidence, vif_ids) based on the distinct set of
    connectionId's across a gateway's attached VIFs.
    """
    connections = sorted({v.get("connectionId", "unknown") for v in vifs})
    vif_ids = [v.get("virtualInterfaceId", "N/A") for v in vifs]

    if len(connections) >= MIN_CONNECTIONS_THRESHOLD:
        return (
            "COMPLIANT",
            f"{len(vifs)} VIF(s) span {len(connections)} distinct connection(s): "
            f"{', '.join(connections)}",
            vif_ids
        )

    return (
        "NON_COMPLIANT",
        f"{len(vifs)} VIF(s) span only {len(connections)} connection(s): "
        f"{', '.join(connections)} - no connection-level redundancy",
        vif_ids
    )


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
            client = session.client("directconnect", region_name=region)
            response = client.describe_virtual_interfaces()
            virtual_interfaces = response.get("virtualInterfaces", [])
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "GatewayType": "N/A",
                "GatewayId": "N/A",
                "VirtualInterfaceIds": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        gateway_groups = group_vifs_by_gateway(virtual_interfaces)

        for (gateway_type, gateway_id), vifs in gateway_groups.items():
            total_checked += 1

            status, evidence, vif_ids = evaluate_gateway(vifs)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region,
                "GatewayType": gateway_type,
                "GatewayId": gateway_id,
                "VirtualInterfaceIds": ", ".join(vif_ids),
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"directconnect_gateway_vif_redundancy_{account_id}.csv"
    fieldnames = ["Account", "Region", "GatewayType", "GatewayId", "VirtualInterfaceIds", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "GatewayType": row["GatewayType"],
                "GatewayId": row["GatewayId"],
                "VirtualInterfaceIds": row["VirtualInterfaceIds"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)
    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV report generated: {csv_file}\n")


if __name__ == "__main__":
    main()