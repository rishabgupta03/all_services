#!/usr/bin/env python3
"""
Control : Network Firewall policy drops or forwards fragmented packets by default
Script  : networkfirewall_policy_default_action_fragmented_packets.py
"""

import argparse
import csv
import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Network Firewall policy drops or forwards fragmented packets by default"
CSV_COLUMNS  = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]

# Compliant stateless actions for fragmented packets: drop or forward to stateful
COMPLIANT_ACTIONS = {
    "aws:drop",
    "aws:forward_to_sfe",
}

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
            aws_access_key_id     = creds["AccessKeyId"],
            aws_secret_access_key = creds["SecretAccessKey"],
            aws_session_token     = creds["SessionToken"],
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

def _err_code(exc):
    """Extract error code string from a ClientError."""
    return exc.response["Error"]["Code"]


def _skip(account_id, region, policy_name, policy_arn, reason):
    return {
        "Account":     account_id,
        "Region":      region,
        "ResourceId":  policy_name,
        "ResourceArn": policy_arn,
        "Status":      "SKIPPED",
        "Evidence":    reason,
    }


def _list_policies(client):
    """Paginate through all firewall policies in a region."""
    paginator = client.get_paginator("list_firewall_policies")
    policies = []
    for page in paginator.paginate():
        policies.extend(page.get("FirewallPolicies", []))
    return policies


def _is_compliant_action(actions):
    """
    Return True if ALL actions are compliant (drop or forward to stateful).
    An empty list is treated as non-compliant — no action means undefined behaviour.
    """
    if not actions:
        return False
    return all(a in COMPLIANT_ACTIONS for a in actions)


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):
    account_id    = get_account_id(session)
    regions       = get_regions(session)
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to Scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("network-firewall", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A",
                                  f"Client init failed: {_err_code(e)}"))
            continue

        # ── List firewall policies ──────────────────────────────────────────
        try:
            policies = _list_policies(client)
        except ClientError as e:
            code = _err_code(e)
            reason = (
                f"Access denied listing firewall policies: {code}"
                if code in ("AccessDeniedException", "AccessDenied")
                else f"Error listing firewall policies: {code}"
            )
            skipped += 1
            results.append(_skip(account_id, region, "N/A", "N/A", reason))
            continue

        if not policies:
            continue  # No policies in region — nothing to evaluate

        # ── Evaluate each policy ────────────────────────────────────────────
        for pol in tqdm(policies, desc=f"  {region}", leave=False):
            pol_arn  = pol.get("Arn", "N/A")
            pol_name = pol.get("Name", "N/A")
            total_checked += 1

            try:
                resp       = client.describe_firewall_policy(FirewallPolicyArn=pol_arn)
                fp_details = resp.get("FirewallPolicy", {})

                # Key field: StatelessFragmentDefaultActions applies to fragmented packets
                fragment_actions = fp_details.get("StatelessFragmentDefaultActions", [])

                if _is_compliant_action(fragment_actions):
                    status   = "COMPLIANT"
                    evidence = (
                        f"StatelessFragmentDefaultActions is set to: "
                        f"{', '.join(fragment_actions)} — fragmented packets are dropped "
                        f"or forwarded to stateful inspection"
                    )
                    compliant += 1
                else:
                    action_str = ", ".join(fragment_actions) if fragment_actions else "not configured"
                    status     = "NON_COMPLIANT"
                    evidence   = (
                        f"StatelessFragmentDefaultActions is '{action_str}'. "
                        f"Expected one of: {', '.join(sorted(COMPLIANT_ACTIONS))}. "
                        f"'aws:pass' allows fragmented packets through without inspection."
                    )
                    non_compliant += 1

            except ClientError as e:
                code = _err_code(e)
                skipped += 1
                total_checked -= 1  # Not successfully evaluated
                if code in ("AccessDeniedException", "AccessDenied"):
                    reason = f"Access denied reading firewall policy: {code}"
                elif code == "ResourceNotFoundException":
                    reason = f"Firewall policy not found (may have been deleted): {code}"
                else:
                    reason = f"Error reading firewall policy: {code}"
                results.append(_skip(account_id, region, pol_name, pol_arn, reason))
                continue

            results.append({
                "Account":     account_id,
                "Region":      region,
                "ResourceId":  pol_name,
                "ResourceArn": pol_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"networkfirewall_policy_default_action_fragmented_packets_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in results:
            writer.writerow({col: row.get(col, "N/A") for col in CSV_COLUMNS})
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

    print("=" * 54)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 54)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 54)
    print(f"  CONTROL       : {CONTROL_NAME}")
    print(f"  ACCOUNT       : {account_id}")
    print(f"  TOTAL CHECKED : {total_checked}")
    print(f"  COMPLIANT     : {compliant}")
    print(f"  NON-COMPLIANT : {non_compliant}")
    print(f"  SKIPPED       : {skipped}")
    print(f"  OVERALL       : {overall}")
    print(f"  CSV GENERATED : {csv_file}")
    print("=" * 54 + "\n")


if __name__ == "__main__":
    main()