#!/usr/bin/env python3
"""
Control  : S3 Glacier vault has NO policy OR its policy does NOT allow
           access to everyone (no public access)
Rationale: A Glacier vault with a resource-based policy that contains
           Principal:"*" with an Allow statement and no scoping condition
           grants unrestricted public access to archived data — any AWS
           principal in the world can InitiateJob, GetJobOutput, or even
           DeleteArchive on the vault.

How AWS exposes this:
  Client    : boto3.client('glacier')  ← NOT 's3' or 's3glacier'
  Enumerate : list_vaults(accountId='-')
              Manual pagination via 'Marker' field — NOT standard NextToken
  Get policy: get_vault_access_policy(accountId='-', vaultName=name)
              Raises ResourceNotFoundException when NO policy exists

CRITICAL API facts:
  1. Every Glacier API call requires accountId='-' (hyphen) as a parameter.
     Omitting it or passing a real account ID without hyphens both work, but
     '-' is the standard boto3 convention and is set as default.

  2. list_vaults does NOT use standard NextToken pagination.
     It uses a 'Marker' field in the response. If Marker is present and
     non-None in the response, there are more vaults. Pass it as the
     'marker' parameter in the next call. A script using get_paginator()
     or NextToken will silently miss vaults beyond the first page.

  3. get_vault_access_policy raises ResourceNotFoundException (HTTP 404)
     when no policy is set — this is NOT an error. It means the vault has
     no policy at all → COMPLIANT (no public access possible via policy).

  4. The policy is at resp["policy"]["Policy"] — a JSON string.

Public access detection logic (same as EventBridge bus control):
  A statement grants public access if ALL of the following are true:
    1. Effect == "Allow"
    2. Principal is "*" OR Principal.AWS == "*" OR Principal.AWS contains "*"
    3. No scoping condition (aws:PrincipalOrgID, aws:SourceAccount, etc.)

  Deny statements with Principal:"*" are the standard Vault Lock pattern
  (e.g. deny DeleteArchive for compliance). These must NOT be flagged —
  a Deny never grants public access.

  Allow statements with Principal:"*" but scoped by a condition key
  (e.g. aws:PrincipalOrgID) are org-scoped, not fully public → COMPLIANT.

Vault Lock vs Vault Access Policy — two completely different things:
  Vault Lock  → get_vault_lock()      → WORM / retention enforcement
  Vault Access → get_vault_access_policy() → who can access the vault
  This control ONLY evaluates the vault ACCESS policy, not the lock policy.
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
            RoleSessionName="glacier-vault-policy-audit"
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

def _skipped_row(region, vault_name, vault_arn, has_policy, public_stmts, reason):
    return {
        "Region":           region,
        "VaultName":        vault_name,
        "VaultArn":         vault_arn,
        "HasPolicy":        has_policy,
        "PublicStatements": public_stmts,
        "Status":           "SKIPPED",
        "Evidence":         reason,
    }

def client_error_row(e: ClientError, region, vault_name="N/A", vault_arn="N/A"):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, vault_name, vault_arn, "N/A", "N/A", reason)


# ==================================================
# HELPERS  –  manual pagination for list_vaults
# ==================================================

def _list_all_vaults(client) -> list:
    """
    list_vaults uses Marker-based pagination, NOT standard NextToken.
    A wrong script using get_paginator() or checking for NextToken will
    silently miss all vaults beyond the first 10 (default page size).
    """
    vaults = []
    kwargs = {"accountId": "-"}
    while True:
        resp = client.list_vaults(**kwargs)
        vaults.extend(resp.get("VaultList", []))
        marker = resp.get("Marker")
        if not marker:
            break
        kwargs["marker"] = marker
    return vaults


# ==================================================
# HELPERS  –  public access policy analysis
# ==================================================

# Condition keys that scope a Principal:"*" to a restricted set
_SCOPING_CONDITION_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:principalaccount",
}

# Regex to extract 12-digit AWS account ID from an ARN or bare string
_ACCOUNT_ID_RE = re.compile(r"(?:arn:aws[^:]*:iam::)?(\d{12})")


def _is_wildcard_principal(principal) -> bool:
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
    if not condition:
        return False
    for _op, key_values in condition.items():
        for key in key_values:
            if key.lower() in _SCOPING_CONDITION_KEYS:
                return True
    return False


def _find_public_statements(policy_str: str) -> list:
    """
    Parse the vault access policy JSON and return a list of statement
    identifiers where Allow + wildcard principal + no scoping condition.
    Returns None if JSON is malformed.
    """
    try:
        policy = json.loads(policy_str)
    except (json.JSONDecodeError, TypeError):
        return None

    public = []
    for idx, stmt in enumerate(policy.get("Statement", [])):
        effect    = stmt.get("Effect", "")
        principal = stmt.get("Principal")
        condition = stmt.get("Condition", {})

        # Only Allow statements grant access — Deny statements are
        # the standard Vault Lock pattern and must NOT be flagged
        if effect != "Allow":
            continue

        if not _is_wildcard_principal(principal):
            continue

        if _has_scoping_condition(condition):
            continue

        # Allow + wildcard + no scoping = public access
        sid     = stmt.get("Sid", f"Statement[{idx}]")
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        public.append(f"{sid}(actions={actions})")

    return public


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
            # CRITICAL: use 'glacier' client, NOT 's3' or any other client
            client = session.client("glacier", region_name=region)
            vaults = _list_all_vaults(client)
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        if not vaults:
            continue  # No vaults in this region — nothing to evaluate

        for vault in tqdm(vaults, desc=f"  {region}",
                          unit="vault", leave=False):
            vault_name = vault.get("VaultName", "N/A")
            vault_arn  = vault.get("VaultARN",  "N/A")

            # ── Fetch the vault access policy ─────────────────────────────────
            # get_vault_access_policy raises ResourceNotFoundException (404)
            # when no policy exists. This is NOT an error — it means the vault
            # has no policy at all → no public access possible → COMPLIANT.
            #
            # WRONG approach: treating ResourceNotFoundException as an error/skip
            # → marks every vault without a policy as SKIPPED, inflating skip
            #   count and hiding compliant vaults from the report.
            try:
                resp       = client.get_vault_access_policy(
                    accountId="-",
                    vaultName=vault_name
                )
                policy_str = resp.get("policy", {}).get("Policy", "")
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    # No policy attached — vault is NOT publicly accessible
                    total_checked += 1
                    compliant += 1
                    results.append({
                        "Region":           region,
                        "VaultName":        vault_name,
                        "VaultArn":         vault_arn,
                        "HasPolicy":        "False",
                        "PublicStatements": "none",
                        "Status":           "COMPLIANT",
                        "Evidence":         (
                            f"Vault '{vault_name}' has no resource-based access "
                            f"policy. Access is restricted to the owning account "
                            f"via IAM identity-based policies only. "
                            f"No public access is possible."
                        ),
                    })
                    continue
                else:
                    skipped += 1
                    results.append(client_error_row(e, region, vault_name, vault_arn))
                    continue

            # ── Handle empty policy string ────────────────────────────────────
            if not policy_str:
                total_checked += 1
                compliant += 1
                results.append({
                    "Region":           region,
                    "VaultName":        vault_name,
                    "VaultArn":         vault_arn,
                    "HasPolicy":        "False",
                    "PublicStatements": "none",
                    "Status":           "COMPLIANT",
                    "Evidence":         (
                        f"Vault '{vault_name}' has an empty access policy "
                        f"(no statements). No public access granted."
                    ),
                })
                continue

            # ── Analyse policy for public Allow statements ────────────────────
            public_stmts = _find_public_statements(policy_str)

            if public_stmts is None:
                skipped += 1
                results.append(_skipped_row(
                    region, vault_name, vault_arn, "True", "N/A",
                    "Vault access policy JSON could not be parsed – "
                    "manual review required"
                ))
                continue

            total_checked += 1

            if public_stmts:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Vault '{vault_name}' has {len(public_stmts)} public Allow "
                    f"statement(s) with Principal:\"*\" and no scoping condition: "
                    f"{'; '.join(public_stmts)}. "
                    f"This grants unrestricted access to anyone in the world. "
                    f"Remediation: remove the public Allow statements or add a "
                    f"scoping condition such as aws:PrincipalOrgID to restrict "
                    f"access to your organisation."
                )
            else:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Vault '{vault_name}' has a resource-based policy but no "
                    f"Allow statement grants public (Principal:\"*\") access. "
                    f"All Allow statements are restricted to specific principals "
                    f"or are scoped by conditions."
                )

            results.append({
                "Region":           region,
                "VaultName":        vault_name,
                "VaultArn":         vault_arn,
                "HasPolicy":        "True",
                "PublicStatements": (
                    ", ".join(public_stmts) if public_stmts else "none"
                ),
                "Status":           status,
                "Evidence":         evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"glacier_vault_policy_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "VaultName", "VaultArn",
        "HasPolicy", "PublicStatements", "Status", "Evidence",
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
        description="Check S3 Glacier vaults have no public access policy"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 62)
    print("CONTROL : Glacier Vault Has No Public Access Policy")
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
    print(f"  Control        : Glacier Vault Has No Public Access Policy")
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
