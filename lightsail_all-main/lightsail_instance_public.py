#!/usr/bin/env python3
"""
Control : Lightsail instance has no publicly accessible ports

Logic   :
  For every Lightsail instance in every enabled region, check all firewall
  port rules via get_instance_port_states. A port is publicly accessible if:
    - cidrs contains "0.0.0.0/0"   (all IPv4)
    - ipv6Cidrs contains "::/0"    (all IPv6)

  cidrListAliases = ["lightsail-connect"] is NOT public — it only allows
  the Lightsail browser-based SSH/RDP console, not the open internet.
  This must NOT be flagged as a public port.

  COMPLIANT     → No port rule has 0.0.0.0/0 or ::/0 in cidrs/ipv6Cidrs
  NON_COMPLIANT → At least one port rule allows 0.0.0.0/0 or ::/0
  SKIPPED       → Access denied or Lightsail unavailable in region

  API flow (two-step per instance):
    Step 1: get_instances          → list all instances (paginated)
    Step 2: get_instance_port_states(instanceName) → port rules per instance
            (NOT paginated — returns all ports in one call)

  Same Lightsail pagination quirks as previous scripts:
    nextPageToken / pageToken (NOT NextToken)
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME   = "Lightsail instance has no publicly accessible ports"
PUBLIC_IPV4    = "0.0.0.0/0"
PUBLIC_IPV6    = "::/0"
CONSOLE_ALIAS  = "lightsail-connect"   # NOT public — Lightsail console only


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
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
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================
def list_all_instances(client):
    """Paginate get_instances using Lightsail nextPageToken/pageToken."""
    instances = []
    kwargs    = {}
    while True:
        resp = client.get_instances(**kwargs)
        instances.extend(resp.get("instances", []))
        next_token = resp.get("nextPageToken")
        if not next_token:
            break
        kwargs["pageToken"] = next_token
    return instances


def port_range_str(port):
    """Human-readable port range string."""
    from_port = port.get("fromPort", "?")
    to_port   = port.get("toPort", "?")
    protocol  = port.get("protocol", "?")
    if from_port == to_port:
        return f"{protocol}/{from_port}"
    return f"{protocol}/{from_port}-{to_port}"


def is_publicly_accessible(port_rule):
    """
    Returns True if a port rule allows access from the open internet.
    Checks both IPv4 (0.0.0.0/0) and IPv6 (::/0).
    Does NOT flag lightsail-connect alias — that's Lightsail console only.
    """
    cidrs      = port_rule.get("cidrs", [])
    ipv6_cidrs = port_rule.get("ipv6Cidrs", [])
    return PUBLIC_IPV4 in cidrs or PUBLIC_IPV6 in ipv6_cidrs


def evaluate_port_states(port_states, instance_name):
    """
    Returns (status, evidence, public_ports_summary).
    Scans all port rules for publicly accessible CIDRs.
    """
    public_ports = []

    for port in port_states:
        if is_publicly_accessible(port):
            cidrs      = port.get("cidrs", [])
            ipv6_cidrs = port.get("ipv6Cidrs", [])
            aliases    = port.get("cidrListAliases", [])
            public_ports.append({
                "port":       port_range_str(port),
                "cidrs":      cidrs,
                "ipv6Cidrs":  ipv6_cidrs,
                "aliases":    aliases,
            })

    if not public_ports:
        # Check if any port has lightsail-connect only — still COMPLIANT
        console_only = [
            port_range_str(p) for p in port_states
            if CONSOLE_ALIAS in p.get("cidrListAliases", [])
            and not is_publicly_accessible(p)
        ]
        console_note = (
            f" (Lightsail console-only ports present: "
            f"{', '.join(console_only)})"
            if console_only else ""
        )
        return (
            "COMPLIANT",
            f"No publicly accessible ports (0.0.0.0/0 or ::/0) found "
            f"on instance '{instance_name}'.{console_note} "
            "All firewall rules restrict access to specific IP ranges.",
            "None",
        )

    # Build summary of public ports
    public_summary = "; ".join(
        f"{p['port']} "
        f"(cidrs: {p['cidrs'] or 'none'}, "
        f"ipv6: {p['ipv6Cidrs'] or 'none'})"
        for p in public_ports
    )
    return (
        "NON_COMPLIANT",
        f"{len(public_ports)} publicly accessible port rule(s) found "
        f"on instance '{instance_name}': {public_summary}. "
        "Restrict cidrs to specific IP ranges and remove 0.0.0.0/0 "
        "and ::/0 to prevent open internet access.",
        public_summary,
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            client    = session.client("lightsail", region_name=region)
            instances = list_all_instances(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("UnsupportedRegionException",
                        "InvalidInputException",
                        "RegionDisabledException"):
                continue   # Lightsail not available here — silent skip
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not instances:
            continue

        for instance in tqdm(instances, desc=f"  {region}", leave=False):
            inst_name   = instance.get("name", "N/A")
            inst_arn    = instance.get("arn", "N/A")
            blueprint   = instance.get("blueprintName", "N/A")
            inst_state  = instance.get("state", {}).get("name", "N/A")
            inst_region = instance.get(
                "location", {}).get("regionName", region)

            # ── Step 2: get port states for this instance ──────────────
            try:
                port_resp   = client.get_instance_port_states(
                    instanceName=inst_name)
                port_states = port_resp.get("portStates", [])
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, inst_region, inst_name, inst_arn,
                    blueprint, inst_state, "SKIPPED",
                    f"get_instance_port_states failed: {code}",
                ))
                continue

            status, evidence, public_summary = evaluate_port_states(
                port_states, inst_name)

            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append(_row(
                account_id, inst_region, inst_name, inst_arn,
                blueprint, inst_state, status, evidence,
                public_ports=public_summary,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, inst_name, inst_arn,
         blueprint, state, status, evidence,
         public_ports="N/A"):
    return {
        "Account":          account,
        "Region":           region,
        "InstanceName":     inst_name,
        "ResourceArn":      inst_arn,
        "Blueprint":        blueprint,
        "InstanceState":    state,
        "PublicPorts":      public_ports,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"lightsail_instance_no_public_ports_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "InstanceName", "ResourceArn",
        "Blueprint", "InstanceState", "PublicPorts",
        "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check: Lightsail instance has no publicly accessible ports"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()