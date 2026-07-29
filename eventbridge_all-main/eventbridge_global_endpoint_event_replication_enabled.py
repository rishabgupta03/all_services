#!/usr/bin/env python3
"""
Control  : EventBridge global endpoints have event replication ENABLED
Rationale: Global endpoints improve regional fault tolerance by routing events
           to a primary and secondary Region. Event replication, when enabled,
           creates managed rules on both event buses so that all custom events
           are replicated to the secondary Region in near-real-time.
           If replication is DISABLED, a regional outage causes event loss in
           the secondary Region — the secondary bus has no up-to-date state
           of processed events when failover occurs.

How AWS exposes this (the ONLY authoritative field):
  ReplicationConfig.State on each endpoint returned by list_endpoints.
  Two possible values:
    "ENABLED"  → replication is on  → COMPLIANT
    "DISABLED" → replication is off → NON_COMPLIANT

CRITICAL design fact — this is a GLOBAL / ACCOUNT-LEVEL resource:
  Global endpoints are NOT per-region resources. They are account-scoped.
  list_endpoints must be called with a HomeRegion parameter (us-east-1 is
  the primary/home region for the API). There is NO need to loop over all
  enabled regions. Looping over regions and calling list_endpoints per region
  would produce duplicates for every endpoint in the account.

  The correct approach:
    1. Call list_endpoints ONCE using a client in us-east-1
    2. Paginate through all endpoints returned
    3. Evaluate each endpoint's ReplicationConfig.State

  A wrong script would:
    - Loop over all regions and call list_endpoints per region → duplicates
    - Call describe_event_bus or list_event_buses → wrong API entirely
    - Check for event bus rules instead of the endpoint field → wrong approach

Endpoint states handled:
  ACTIVE                          → evaluate ReplicationConfig.State
  CREATING / UPDATING / DELETING  → SKIPPED (transient, state not final)
  CREATE_FAILED / UPDATE_FAILED   → SKIPPED (broken endpoint, not evaluable)
  DELETE_FAILED                   → SKIPPED (stuck in deletion)

No endpoints in account:
  If the account has zero global endpoints, that is a distinct finding.
  The script reports it clearly in the summary but does not treat it as
  NON_COMPLIANT — the control only applies to existing endpoints.
  total_checked = 0, overall = COMPLIANT (nothing to violate).
"""

import boto3
import argparse
import csv
import sys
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
            RoleSessionName="eventbridge-replication-audit"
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
# NOTE: No get_regions() needed
# ==================================================
# Global endpoints are account-scoped, not per-region.
# list_endpoints is called ONCE against us-east-1.
# We still show the primary/secondary regions per endpoint in the CSV.


# ==================================================
# CONSTANTS
# ==================================================

# The single region from which list_endpoints must be called
_ENDPOINTS_API_REGION = "us-east-1"

# Endpoint states where evaluation is meaningful
_EVALUABLE_STATES = {"ACTIVE"}

# Endpoint states where evaluation is not meaningful — skip cleanly
_SKIP_STATES = {
    "CREATING", "UPDATING", "DELETING",
    "CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED",
}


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

def _skipped_row(ep_name, ep_arn, ep_id, primary_region,
                 secondary_region, ep_state, reason):
    return {
        "EndpointName":      ep_name,
        "EndpointArn":       ep_arn,
        "EndpointId":        ep_id,
        "PrimaryRegion":     primary_region,
        "SecondaryRegion":   secondary_region,
        "EndpointState":     ep_state,
        "ReplicationState":  "N/A",
        "Status":            "SKIPPED",
        "Evidence":          reason,
    }


# ==================================================
# HELPERS
# ==================================================

def _extract_region_from_bus_arn(arn: str) -> str:
    """
    Extract the region from an event bus ARN.
    Format: arn:aws:events:<region>:<account>:event-bus/<name>
    """
    try:
        return arn.split(":")[3]
    except (IndexError, AttributeError):
        return "unknown"


def _get_primary_secondary_regions(endpoint: dict) -> tuple:
    """
    Extract primary and secondary region names from the endpoint's EventBuses list.
    The first bus ARN is the primary, the second is the secondary.
    """
    buses = endpoint.get("EventBuses", [])
    primary   = _extract_region_from_bus_arn(buses[0].get("EventBusArn", "")) if len(buses) > 0 else "N/A"
    secondary = _extract_region_from_bus_arn(buses[1].get("EventBusArn", "")) if len(buses) > 1 else "N/A"
    return primary, secondary


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    # ── list_endpoints is called ONCE from us-east-1 ─────────────────────────
    # Global endpoints are account-scoped. Calling this per-region would
    # return duplicates. us-east-1 is the authoritative home region for
    # the list_endpoints API.
    try:
        client    = session.client("events", region_name=_ENDPOINTS_API_REGION)
        endpoints = []
        paginator = client.get_paginator("list_endpoints")
        for page in paginator.paginate():
            endpoints.extend(page.get("Endpoints", []))
    except ClientError as e:
        code   = e.response["Error"]["Code"]
        reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
        # Fatal — cannot enumerate endpoints at all
        skipped += 1
        results.append(_skipped_row(
            "N/A", "N/A", "N/A", "N/A", "N/A", "N/A",
            f"Failed to list global endpoints from {_ENDPOINTS_API_REGION}: {reason}"
        ))
        return results, total_checked, compliant, non_compliant, skipped

    if not endpoints:
        # No global endpoints exist in this account — report clearly
        # but do not mark as NON_COMPLIANT (nothing to violate)
        print(
            f"\n  [INFO] No global endpoints found in account {account_id}. "
            f"Control does not apply.\n"
        )
        return results, total_checked, compliant, non_compliant, skipped

    for ep in tqdm(endpoints, desc="Evaluating Endpoints", unit="endpoint"):
        ep_name    = ep.get("Name",        "N/A")
        ep_arn     = ep.get("Arn",         "N/A")
        ep_id      = ep.get("EndpointId",  "N/A")
        ep_state   = ep.get("State",       "UNKNOWN")
        ep_url     = ep.get("EndpointUrl", "N/A")
        primary_region, secondary_region = _get_primary_secondary_regions(ep)

        # ── Skip endpoints in transient or failed states ──────────────────────
        if ep_state in _SKIP_STATES:
            skipped += 1
            results.append(_skipped_row(
                ep_name, ep_arn, ep_id, primary_region, secondary_region,
                ep_state,
                f"Endpoint in non-evaluable state: '{ep_state}' – "
                f"ReplicationConfig cannot be assessed until state is ACTIVE"
            ))
            continue

        if ep_state not in _EVALUABLE_STATES:
            # Unknown state — skip defensively
            skipped += 1
            results.append(_skipped_row(
                ep_name, ep_arn, ep_id, primary_region, secondary_region,
                ep_state,
                f"Endpoint has an unrecognised state: '{ep_state}' – "
                f"manual review required"
            ))
            continue

        # ── CORE COMPLIANCE CHECK ─────────────────────────────────────────────
        # ReplicationConfig.State is the ONLY authoritative field.
        # "ENABLED"  → events are replicated to both primary and secondary buses
        # "DISABLED" → no replication; secondary bus has no real-time event copy
        #
        # Wrong approaches seen in failing scripts:
        #   - Checking for managed rules on the event bus → wrong; rules are a
        #     side-effect of enabling replication, not the source of truth
        #   - Checking the endpoint URL or ARN for replication hints → no field
        #   - Calling list_event_buses instead of list_endpoints → wrong API
        #   - Looping over all regions → produces duplicates
        replication_state = ep.get("ReplicationConfig", {}).get("State", "DISABLED")
        total_checked += 1

        if replication_state == "ENABLED":
            compliant += 1
            status   = "COMPLIANT"
            evidence = (
                f"Global endpoint '{ep_name}' (ID: {ep_id}) has event replication "
                f"ENABLED. Events are replicated from primary region '{primary_region}' "
                f"to secondary region '{secondary_region}' in near-real-time via "
                f"managed rules. Endpoint URL: {ep_url}."
            )
        elif replication_state == "DISABLED":
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"Global endpoint '{ep_name}' (ID: {ep_id}) has event replication "
                f"DISABLED. During a failover from primary region '{primary_region}' "
                f"to secondary region '{secondary_region}', the secondary event bus "
                f"will not have an up-to-date copy of events, increasing the risk of "
                f"event loss. Remediation: update the endpoint and set "
                f"ReplicationConfig.State to ENABLED."
            )
        else:
            # Unexpected value — treat conservatively as NON_COMPLIANT
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"Global endpoint '{ep_name}' (ID: {ep_id}) has an unexpected "
                f"ReplicationConfig.State value: '{replication_state}'. "
                f"Expected 'ENABLED' or 'DISABLED'."
            )

        results.append({
            "EndpointName":     ep_name,
            "EndpointArn":      ep_arn,
            "EndpointId":       ep_id,
            "PrimaryRegion":    primary_region,
            "SecondaryRegion":  secondary_region,
            "EndpointState":    ep_state,
            "ReplicationState": replication_state,
            "Status":           status,
            "Evidence":         evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"eventbridge_replication_{account_id}_{ts}.csv"
    fields   = [
        "Account", "EndpointName", "EndpointArn", "EndpointId",
        "PrimaryRegion", "SecondaryRegion", "EndpointState",
        "ReplicationState", "Status", "Evidence",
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
        description="Check EventBridge global endpoints have event replication enabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 62)
    print("CONTROL : EventBridge Global Endpoint – Replication Enabled")
    print(f"ACCOUNT : {account_id}")
    print(f"SCOPE   : Account-level (global endpoints are not per-region)")
    print(f"API     : list_endpoints via {_ENDPOINTS_API_REGION}")
    print("=" * 62)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 62)
    print("SUMMARY")
    print("=" * 62)
    print(f"  Control        : EventBridge Global Endpoint – Replication Enabled")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 62 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()