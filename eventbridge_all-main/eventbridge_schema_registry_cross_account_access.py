#!/usr/bin/env python3
"""
Control  : EventBridge schema registry does NOT allow cross-account access
Rationale: A resource-based policy on a schema registry that grants Allow
           permissions to principals from OTHER AWS accounts gives those
           accounts access to your event schemas — potentially exposing your
           event structure, field names, and data models.
           Only principals from the SAME account should be permitted.

How AWS exposes this:
  Service client : boto3.client('schemas')   ← NOT 'events'
  Enumerate      : list_registries(Scope='Local')  → customer-owned registries only
  Get policy     : get_resource_policy(RegistryName=name) → returns Policy (JSON str)

Cross-account access detection logic:
  Parse the policy JSON. For every Allow statement:
    1. Extract all principal account IDs from:
         - Principal: {"AWS": "arn:aws:iam::123456789012:root"}
         - Principal: {"AWS": ["arn:aws:iam::123456789012:root", ...]}
         - Principal: {"AWS": "123456789012"}        (bare account ID)
         - Principal: "*"                            (wildcard = public/cross-account)
    2. If any principal account ID != the audited account ID → cross-account
    3. If Principal == "*" with NO scoping condition   → cross-account (public)
    4. If Principal == "*" WITH aws:PrincipalOrgID etc → org-scoped (cross-account
       but intentional org access — still NON_COMPLIANT for this control because
       this control is specifically about cross-account, not just public access)

Registry types and scoping:
  Scope='Local'  → customer-created registries (e.g. "my-registry", "discovered-schemas")
  Scope='AWS'    → AWS-managed registries (aws.events, aws.partner.*)
  We evaluate ONLY Local-scoped registries. AWS-managed ones are SKIPPED because:
    a) You cannot attach a resource policy to them
    b) They are not customer-controlled
    c) Any policy on them would be AWS-managed, not a misconfiguration

get_resource_policy raises ResourceNotFoundException if no policy is attached.
  No policy = no cross-account access grant = COMPLIANT (not SKIPPED, not an error).

Principal extraction handles all forms:
  "arn:aws:iam::123456789012:root"     → account 123456789012
  "arn:aws:iam::123456789012:role/X"   → account 123456789012
  "arn:aws:iam::123456789012:user/X"   → account 123456789012
  "123456789012"                        → account 123456789012
  "*"                                   → public/wildcard → treated as cross-account
  {"Service": "events.amazonaws.com"}  → AWS service → NOT cross-account
"""

import boto3
import argparse
import csv
import sys
import json
import re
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
            RoleSessionName="schema-registry-xaccount-audit"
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

def _skipped_row(region, registry_name, registry_arn, reason):
    return {
        "Region":            region,
        "RegistryName":      registry_name,
        "RegistryArn":       registry_arn,
        "HasPolicy":         "N/A",
        "CrossAccountFound": "N/A",
        "CrossAccountPrincipals": "N/A",
        "Status":            "SKIPPED",
        "Evidence":          reason,
    }

def client_error_row(e: ClientError, region, registry_name="N/A", registry_arn="N/A"):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, registry_name, registry_arn, reason)


# ==================================================
# HELPERS  –  cross-account principal detection
# ==================================================

# Regex to extract 12-digit account ID from an ARN or bare account ID string
_ACCOUNT_ID_RE = re.compile(r"(?:arn:aws[^:]*:iam::)?(\d{12})")


def _extract_account_ids(principal_value) -> set:
    """
    Extract all AWS account IDs from a Principal value.
    Returns a set of account ID strings.
    Returns {"*"} if the principal is a wildcard.
    Returns empty set if principal is an AWS service (not cross-account).

    Handles:
      - str: "*", "123456789012",
             "arn:aws:iam::123456789012:root",
             "arn:aws:iam::123456789012:role/MyRole"
      - list: any of the above
      - dict: {"AWS": ...} or {"Service": ...} or {"Federated": ...}
    """
    if principal_value is None:
        return set()

    # Dict form: {"AWS": ..., "Service": ..., "Federated": ...}
    if isinstance(principal_value, dict):
        ids = set()
        for key, val in principal_value.items():
            if key == "Service":
                # AWS service principal — not cross-account
                continue
            if key in ("AWS", "Federated"):
                ids |= _extract_account_ids(val)
        return ids

    # List form
    if isinstance(principal_value, list):
        ids = set()
        for item in principal_value:
            ids |= _extract_account_ids(item)
        return ids

    # String form
    if isinstance(principal_value, str):
        if principal_value == "*":
            return {"*"}
        match = _ACCOUNT_ID_RE.search(principal_value)
        if match:
            return {match.group(1)}

    return set()


def _find_cross_account_principals(policy_str: str, own_account_id: str):
    """
    Parse the policy JSON and return a list of cross-account principal
    descriptors found in Allow statements.

    Returns:
      list  – cross-account principal strings (non-empty = cross-account found)
      None  – policy JSON is malformed (caller should SKIP)
    """
    try:
        policy = json.loads(policy_str)
    except (json.JSONDecodeError, TypeError):
        return None

    cross_account = []
    for idx, stmt in enumerate(policy.get("Statement", [])):
        effect    = stmt.get("Effect", "")
        principal = stmt.get("Principal")
        sid       = stmt.get("Sid", f"Statement[{idx}]")

        # Only Allow statements grant access
        if effect != "Allow":
            continue

        account_ids = _extract_account_ids(principal)

        for acct in account_ids:
            if acct == "*":
                # Wildcard principal — always cross-account regardless of condition
                # (for THIS control: cross-account = NON_COMPLIANT)
                cross_account.append(f"{sid}(Principal:\"*\")")
            elif acct != own_account_id:
                # Explicit foreign account ID
                cross_account.append(f"{sid}(Account:{acct})")

    return cross_account


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            # CRITICAL: use 'schemas' client, NOT 'events' client
            client = session.client("schemas", region_name=region)

            # Scope='Local' → only customer-owned registries
            # Scope='AWS'   → AWS-managed registries (aws.events, aws.partner.*)
            # We evaluate ONLY Local-scoped registries
            paginator  = client.get_paginator("list_registries")
            registries = [
                reg
                for page in paginator.paginate(Scope="Local")
                for reg in page.get("Registries", [])
            ]
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("AccessDenied", "AccessDeniedException"):
                # schemas service may not be enabled/available in all regions
                skipped += 1
                results.append(_skipped_row(
                    region, "N/A", "N/A",
                    f"Access denied to schemas service in {region} – "
                    f"service may not be available or role lacks permission"
                ))
            else:
                skipped += 1
                results.append(client_error_row(e, region))
            continue

        if not registries:
            # No customer registries in this region — nothing to evaluate
            continue

        for reg in tqdm(registries, desc=f"  {region}", unit="registry", leave=False):
            reg_name = reg.get("RegistryName", "N/A")
            reg_arn  = reg.get("RegistryArn",  "N/A")

            # ── Fetch the resource-based policy ───────────────────────────────
            # get_resource_policy raises ResourceNotFoundException if no policy
            # is attached. No policy = no cross-account grant = COMPLIANT.
            try:
                resp       = client.get_resource_policy(RegistryName=reg_name)
                policy_str = resp.get("Policy", "")
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    # No policy attached — not accessible cross-account
                    total_checked += 1
                    compliant += 1
                    results.append({
                        "Region":                 region,
                        "RegistryName":           reg_name,
                        "RegistryArn":            reg_arn,
                        "HasPolicy":              "False",
                        "CrossAccountFound":      "False",
                        "CrossAccountPrincipals": "none",
                        "Status":                 "COMPLIANT",
                        "Evidence":               (
                            f"Registry '{reg_name}' has no resource-based policy. "
                            f"Access is restricted to the owning account only."
                        ),
                    })
                    continue
                else:
                    skipped += 1
                    results.append(client_error_row(e, region, reg_name, reg_arn))
                    continue

            if not policy_str:
                # Empty policy string — treat same as no policy
                total_checked += 1
                compliant += 1
                results.append({
                    "Region":                 region,
                    "RegistryName":           reg_name,
                    "RegistryArn":            reg_arn,
                    "HasPolicy":              "False",
                    "CrossAccountFound":      "False",
                    "CrossAccountPrincipals": "none",
                    "Status":                 "COMPLIANT",
                    "Evidence":               (
                        f"Registry '{reg_name}' has an empty resource policy "
                        f"(no statements). No cross-account access granted."
                    ),
                })
                continue

            # ── Analyse policy for cross-account principals ───────────────────
            # This is the CORE logic:
            # Parse every Allow statement and extract principal account IDs.
            # Any account ID that is NOT the current account = cross-account.
            # Wildcard (*) principal = also treated as cross-account for this control.
            cross_account_principals = _find_cross_account_principals(
                policy_str, account_id
            )

            if cross_account_principals is None:
                # Malformed policy JSON
                skipped += 1
                results.append(_skipped_row(
                    region, reg_name, reg_arn,
                    "Resource policy JSON could not be parsed – manual review required"
                ))
                continue

            total_checked += 1

            if cross_account_principals:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Registry '{reg_name}' has a resource policy granting "
                    f"cross-account access. Offending Allow statement(s): "
                    f"{'; '.join(cross_account_principals)}. "
                    f"Remediation: update the registry policy to restrict "
                    f"Principal to principals within account '{account_id}' only."
                )
            else:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Registry '{reg_name}' has a resource policy but all "
                    f"Allow statements are restricted to the owning account "
                    f"'{account_id}'. No cross-account access found."
                )

            results.append({
                "Region":                 region,
                "RegistryName":           reg_name,
                "RegistryArn":            reg_arn,
                "HasPolicy":              "True",
                "CrossAccountFound":      str(bool(cross_account_principals)),
                "CrossAccountPrincipals": (
                    ", ".join(cross_account_principals)
                    if cross_account_principals else "none"
                ),
                "Status":                 status,
                "Evidence":               evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"schema_registry_xaccount_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "RegistryName", "RegistryArn",
        "HasPolicy", "CrossAccountFound", "CrossAccountPrincipals",
        "Status", "Evidence",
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
        description="Check EventBridge schema registries do not allow cross-account access"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 62)
    print("CONTROL : Schema Registry Does Not Allow Cross-Account Access")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 62)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 62)
    print("SUMMARY")
    print("=" * 62)
    print(f"  Control        : Schema Registry Does Not Allow Cross-Account Access")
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