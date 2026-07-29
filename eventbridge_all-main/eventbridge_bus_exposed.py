#!/usr/bin/env python3
"""
Control  : AWS EventBridge event bus policy does NOT allow public access
Rationale: An event bus with a resource-based policy containing
           Principal: "*" (or Principal: {"AWS": "*"}) and NO condition that
           restricts access to a specific org, account, or IP range is publicly
           accessible — ANY AWS principal in the world can PutEvents, create
           rules, or manage targets on it.

How AWS exposes this:
  list_event_buses returns all event buses (default + custom + partner) in a
  region. Each bus has a 'Policy' field — a JSON string containing the
  resource-based policy. We parse that JSON and inspect every statement.

What makes a bus publicly accessible (NON_COMPLIANT):
  A statement is PUBLIC if ALL of the following are true:
    1. Effect == "Allow"
    2. Principal is "*"  OR  Principal.AWS == "*"  OR  Principal.AWS contains "*"
    3. NO condition that meaningfully restricts the principal to a scoped set:
       - aws:PrincipalOrgID  → restricts to an org      → NOT public
       - aws:PrincipalOrgPaths → restricts to org OU    → NOT public
       - aws:SourceAccount    → restricts to an account → NOT public
       - aws:SourceArn        → restricts to a resource → NOT public
       - aws:SourceOrgID      → restricts to an org     → NOT public

  If Principal is "*" but the condition keys above are present with non-wildcard
  values, the statement is scoped (e.g. org-wide bus pattern) → COMPLIANT.

  "Deny" statements with Principal "*" are irrelevant — a Deny never opens
  public access, it closes it. We only inspect Allow statements.

What makes a bus NOT public (COMPLIANT):
  1. No policy at all (no resource-based policy on the bus)  → COMPLIANT
     The default bus with no policy only allows its own account's events.
  2. Policy exists but every Allow statement either:
     - has a specific principal (not "*")
     - OR has "*" principal but is scoped by one of the condition keys above

Bus types:
  default  – one per region, receives AWS service events
  custom   – created by the customer
  partner  – created by SaaS partners (read-only from compliance POV,
             still evaluated as they can have policies)

NOTE: list_event_buses already returns the Policy field inline — we do NOT
need a separate describe_event_bus call per bus. This is more efficient.
"""

import boto3
import argparse
import csv
import sys
import json
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        sts   = base.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="eventbridge-public-access-audit"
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
# ERROR HANDLING  –  compact, code-aware
# ==================================================

_ERROR_REASONS = {
    "AccessDenied":                "Access denied",
    "AccessDeniedException":       "Access denied",
    "AuthFailure":                 "Authentication failure",
    "UnauthorizedOperation":       "Unauthorized operation",
    "InvalidClientTokenId":        "Invalid credentials / token",
    "OptInRequired":               "Region not opted-in",
    "RequestExpired":              "Request expired – check system clock",
    "Throttling":                  "API throttled – retry later",
    "ServiceUnavailableException": "Service temporarily unavailable",
}

def _skipped_row(region, bus_name, bus_arn, bus_type, reason):
    return {
        "Region":          region,
        "EventBusName":    bus_name,
        "EventBusArn":     bus_arn,
        "BusType":         bus_type,
        "HasPolicy":       "N/A",
        "PublicStatements":"N/A",
        "Status":          "SKIPPED",
        "Evidence":        reason,
    }

def client_error_row(e: ClientError, region):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, "N/A", "N/A", "N/A", reason)


# ==================================================
# HELPERS  –  public-access policy analysis
# ==================================================

# Condition keys that effectively scope a Principal:"*" to a restricted set.
# A statement with any of these in its Condition is NOT considered public.
_SCOPING_CONDITION_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:principalaccount",
}


def _is_wildcard_principal(principal) -> bool:
    """
    Return True if the principal grants access to everyone.

    Handles all forms AWS supports:
      Principal: "*"
      Principal: {"AWS": "*"}
      Principal: {"AWS": ["*", "arn:aws:iam::123456789012:root"]}
      Principal: {"Service": "*"}   (rare but handled)
    """
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for _, val in principal.items():
            if val == "*":
                return True
            if isinstance(val, list) and "*" in val:
                return True
    return False


def _has_scoping_condition(condition: dict) -> bool:
    """
    Return True if the condition block contains at least one key that
    meaningfully restricts a wildcard principal to a scoped set.
    We lowercase all condition operator keys for case-insensitive comparison.
    """
    if not condition:
        return False
    for _operator, key_values in condition.items():
        # key_values is like {"aws:PrincipalOrgID": "o-abc123"}
        for key in key_values:
            if key.lower() in _SCOPING_CONDITION_KEYS:
                return True
    return False


def _find_public_statements(policy_str: str) -> list:
    """
    Parse the policy JSON string and return a list of statement SIDs (or
    indices) that grant public access without adequate scoping conditions.

    Returns an empty list if no public statements are found.
    Returns None if the policy JSON cannot be parsed (caller treats as SKIPPED).
    """
    try:
        policy = json.loads(policy_str)
    except (json.JSONDecodeError, TypeError):
        return None  # Caller will SKIP this bus

    public_stmts = []
    for idx, stmt in enumerate(policy.get("Statement", [])):
        effect    = stmt.get("Effect", "")
        principal = stmt.get("Principal", {})
        condition = stmt.get("Condition", {})

        # Only Allow statements can grant public access
        if effect != "Allow":
            continue

        # Check if principal is wildcard
        if not _is_wildcard_principal(principal):
            continue

        # Principal is "*" — check if a scoping condition saves it
        if _has_scoping_condition(condition):
            # e.g. Principal:"*" with aws:PrincipalOrgID → org-scoped, not public
            continue

        # Reached here: Allow + wildcard principal + no scoping condition = PUBLIC
        sid   = stmt.get("Sid", f"Statement[{idx}]")
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        public_stmts.append(f"{sid}(actions={actions})")

    return public_stmts


def _classify_bus_type(name: str, arn: str) -> str:
    """Determine bus type from name / ARN heuristics."""
    if name == "default":
        return "default"
    if "/aws.partner/" in arn:
        return "partner"
    return "custom"


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            client = session.client("events", region_name=region)
            # list_event_buses returns default + custom + partner buses
            # and already includes the Policy field — no extra API call needed
            buses = []
            paginator = client.get_paginator("list_event_buses")
            for page in paginator.paginate():
                buses.extend(page.get("EventBuses", []))
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        for bus in tqdm(buses, desc=f"  {region}", unit="bus", leave=False):
            bus_name   = bus.get("Name", "N/A")
            bus_arn    = bus.get("Arn",  "N/A")
            policy_str = bus.get("Policy", "")   # empty string = no policy
            bus_type   = _classify_bus_type(bus_name, bus_arn)

            # ── No policy attached ────────────────────────────────────────────
            # A bus with no resource-based policy is accessible only by the
            # owning account (for default) or nobody externally (for custom).
            # This is inherently COMPLIANT for the public-access control.
            if not policy_str:
                total_checked += 1
                compliant += 1
                results.append({
                    "Region":           region,
                    "EventBusName":     bus_name,
                    "EventBusArn":      bus_arn,
                    "BusType":          bus_type,
                    "HasPolicy":        "False",
                    "PublicStatements": "none",
                    "Status":           "COMPLIANT",
                    "Evidence":         (
                        f"{bus_type.capitalize()} event bus '{bus_name}' has no "
                        f"resource-based policy. Access is restricted to the "
                        f"owning account only."
                    ),
                })
                continue

            # ── Parse the policy and find public statements ───────────────────
            public_stmts = _find_public_statements(policy_str)

            if public_stmts is None:
                # Policy JSON could not be parsed — SKIP defensively
                skipped += 1
                results.append(_skipped_row(
                    region, bus_name, bus_arn, bus_type,
                    "Policy JSON could not be parsed – manual review required"
                ))
                continue

            total_checked += 1

            if public_stmts:
                # At least one Allow statement grants unrestricted public access
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"{bus_type.capitalize()} event bus '{bus_name}' has "
                    f"{len(public_stmts)} public Allow statement(s) with "
                    f"Principal:\"*\" and no scoping condition: "
                    f"{'; '.join(public_stmts)}. "
                    f"Remediation: add a condition such as aws:PrincipalOrgID "
                    f"to scope access, or replace \"*\" with specific account ARNs."
                )
            else:
                # Policy exists but every Allow is scoped — not publicly accessible
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"{bus_type.capitalize()} event bus '{bus_name}' has a "
                    f"resource-based policy, but all Allow statements are "
                    f"scoped (no unguarded Principal:\"*\" found)."
                )

            results.append({
                "Region":           region,
                "EventBusName":     bus_name,
                "EventBusArn":      bus_arn,
                "BusType":          bus_type,
                "HasPolicy":        "True",
                "PublicStatements": ", ".join(public_stmts) if public_stmts else "none",
                "Status":           status,
                "Evidence":         evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"eventbridge_public_access_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "EventBusName", "EventBusArn",
        "BusType", "HasPolicy", "PublicStatements", "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check EventBridge event bus policies do not allow public access"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 60)
    print("CONTROL : EventBridge Event Bus Policy – No Public Access")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control        : EventBridge Event Bus Policy – No Public Access")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 60 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()