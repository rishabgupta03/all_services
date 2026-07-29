#!/usr/bin/env python3
"""
Control  : All AWS FMS (Firewall Manager) policies in the admin account are
           compliant for ALL member accounts in scope.
Rationale: An FMS policy that is NON_COMPLIANT for a member account means that
           account has resources not protected by — or violating — that security
           policy (WAF, Shield Advanced, Security Group, Network Firewall, etc.).
           Every in-scope account must be fully compliant with every FMS policy.

How AWS exposes this:
  Step 1: list_policies()          → all FMS policies in the admin account
  Step 2: list_compliance_status(PolicyId) → per-account compliance for that policy
           Returns PolicyComplianceStatus objects, one per member account in scope.

  Each PolicyComplianceStatus contains:
    MemberAccount     – the account being evaluated
    EvaluationResults – list of EvaluationResult objects, one per evaluation type
      ComplianceStatus  : "COMPLIANT" | "NON_COMPLIANT"
      ViolatorCount     : number of non-compliant resources
      EvaluationLimitExceeded : True if >100 resources are non-compliant
    IssueInfoMap      – non-empty if a dependent service (WAF/Config) has errors

Compliance rule (applied at the Policy × Account level):
  COMPLIANT     – ALL EvaluationResults for this account have ComplianceStatus == "COMPLIANT"
  NON_COMPLIANT – ANY EvaluationResult has ComplianceStatus == "NON_COMPLIANT"
  SKIPPED       – IssueInfoMap is non-empty (dependent service issue prevents evaluation)

CRITICAL structural fact — FMS is a GLOBAL service:
  FMS APIs must be called from us-east-1 only. There is no per-region enumeration.
  A wrong script that loops over all regions and calls list_policies per region will:
    a) Get errors in most regions (FMS not available there)
    b) Produce duplicates in us-east-1
  The correct approach: one FMS client in us-east-1, no region loop.

The resource counted / evaluated is the (Policy, MemberAccount) pair.
  total_checked = number of (policy × account) pairs evaluated
  compliant     = pairs where account is fully compliant with that policy
  non_compliant = pairs where account has at least one non-compliant result
  skipped       = pairs with service issues preventing evaluation

Wrong approaches seen in failing scripts:
  - Calling list_policies per region → wrong (FMS is global)
  - Using get_compliance_detail instead of list_compliance_status →
      get_compliance_detail gives per-RESOURCE detail for one account; it does
      not give you the account-level summary across all accounts efficiently
  - Only checking ViolatorCount > 0 → wrong; EvaluationLimitExceeded can be
      True with ViolatorCount = 0 (count capped at 100)
  - Ignoring IssueInfoMap → misses cases where evaluation is unreliable
  - Treating EvaluationResults as a single item → it is a LIST; an account can
      have multiple evaluation results (e.g. one per resource type)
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
            RoleSessionName="fms-compliance-audit"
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
# NOTE: No get_regions() — FMS is a GLOBAL service
# ==================================================
# All FMS API calls must go to us-east-1. No region loop.

_FMS_REGION = "us-east-1"


# ==================================================
# ERROR HANDLING  –  compact, code-aware
# ==================================================

_ERROR_REASONS = {
    "AccessDenied":                "Access denied",
    "AccessDeniedException":       "Access denied",
    "AuthFailure":                 "Authentication failure",
    "UnauthorizedOperation":       "Unauthorized operation",
    "InvalidOperationException":   "Invalid operation – verify this account is the FMS admin",
    "InvalidInputException":       "Invalid input",
    "ResourceNotFoundException":   "Resource not found",
    "InternalErrorException":      "FMS internal error – retry later",
    "LimitExceededException":      "API limit exceeded",
    "OptInRequired":               "Region not opted-in",
    "RequestExpired":              "Request expired – check system clock",
    "Throttling":                  "API throttled – retry later",
}

def _skipped_row(policy_id, policy_name, policy_type,
                 member_account, violator_count, issue_info, reason):
    return {
        "PolicyId":       policy_id,
        "PolicyName":     policy_name,
        "PolicyType":     policy_type,
        "MemberAccount":  member_account,
        "ViolatorCount":  violator_count,
        "LimitExceeded":  "N/A",
        "IssueInfo":      issue_info,
        "Status":         "SKIPPED",
        "Evidence":       reason,
    }


# ==================================================
# HELPERS
# ==================================================

def _summarise_evaluation_results(evaluation_results: list) -> tuple:
    """
    Evaluate the list of EvaluationResult objects for one (policy, account) pair.

    Returns:
      (is_compliant: bool, total_violators: int, limit_exceeded: bool)

    An account is NON_COMPLIANT if ANY result has ComplianceStatus == "NON_COMPLIANT".
    total_violators = sum of ViolatorCount across all results.
    limit_exceeded  = True if ANY result has EvaluationLimitExceeded == True.
    """
    is_compliant    = True
    total_violators = 0
    limit_exceeded  = False

    for result in evaluation_results:
        status = result.get("ComplianceStatus", "NON_COMPLIANT")
        if status == "NON_COMPLIANT":
            is_compliant = False
        total_violators += result.get("ViolatorCount", 0)
        if result.get("EvaluationLimitExceeded", False):
            limit_exceeded = True

    return is_compliant, total_violators, limit_exceeded


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    # ── Step 1: Enumerate all FMS policies ───────────────────────────────────
    # FMS is global — one client in us-east-1, no region loop
    try:
        fms       = session.client("fms", region_name=_FMS_REGION)
        paginator = fms.get_paginator("list_policies")
        policies  = [
            p
            for page in paginator.paginate()
            for p in page.get("PolicyList", [])
        ]
    except ClientError as e:
        code   = e.response["Error"]["Code"]
        reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
        # Fatal — cannot enumerate policies at all
        skipped += 1
        results.append(_skipped_row(
            "N/A", "N/A", "N/A", "N/A", "N/A", "N/A",
            f"Failed to list FMS policies from {_FMS_REGION}: {reason}. "
            f"Ensure this account is the designated FMS administrator."
        ))
        return results, total_checked, compliant, non_compliant, skipped

    if not policies:
        print(
            f"\n  [INFO] No FMS policies found in account {account_id}. "
            f"Control does not apply.\n"
        )
        return results, total_checked, compliant, non_compliant, skipped

    print(f"\n  Found {len(policies)} FMS policy/policies. "
          f"Evaluating compliance per account...\n")

    # ── Step 2: For each policy, get compliance status for all member accounts ─
    for policy in tqdm(policies, desc="Evaluating Policies", unit="policy"):
        policy_id   = policy.get("PolicyId",   "N/A")
        policy_name = policy.get("PolicyName", "N/A")
        policy_type = policy.get("SecurityServiceType", "N/A")

        try:
            cs_paginator       = fms.get_paginator("list_compliance_status")
            compliance_entries = [
                entry
                for page in cs_paginator.paginate(PolicyId=policy_id)
                for entry in page.get("PolicyComplianceStatusList", [])
            ]
        except ClientError as e:
            code   = e.response["Error"]["Code"]
            reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
            skipped += 1
            results.append(_skipped_row(
                policy_id, policy_name, policy_type,
                "N/A", "N/A", "N/A",
                f"Failed to list compliance status for policy '{policy_name}': {reason}"
            ))
            continue

        # ── Step 3: Evaluate each (policy, account) pair ──────────────────────
        for entry in compliance_entries:
            member_account     = entry.get("MemberAccount", "N/A")
            evaluation_results = entry.get("EvaluationResults", [])
            issue_info_map     = entry.get("IssueInfoMap", {})

            # IssueInfoMap non-empty = dependent service (WAF/Config) has errors
            # Evaluation results may be stale or incomplete — SKIP
            if issue_info_map:
                issues = "; ".join(
                    f"{svc}: {msg}" for svc, msg in issue_info_map.items()
                )
                skipped += 1
                results.append(_skipped_row(
                    policy_id, policy_name, policy_type,
                    member_account, "N/A", issues,
                    f"Dependent service issue prevents reliable evaluation: {issues}"
                ))
                continue

            if not evaluation_results:
                # No results yet — FMS has not evaluated this account yet
                skipped += 1
                results.append(_skipped_row(
                    policy_id, policy_name, policy_type,
                    member_account, 0, "",
                    "No evaluation results available yet – FMS may not have "
                    "completed its first evaluation for this account"
                ))
                continue

            # ── Core compliance decision ───────────────────────────────────────
            # EvaluationResults is a LIST — an account can have multiple results.
            # We must check ALL of them. If ANY is NON_COMPLIANT → NON_COMPLIANT.
            is_compliant, total_violators, limit_exceeded = \
                _summarise_evaluation_results(evaluation_results)

            total_checked += 1

            if is_compliant:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Account '{member_account}' is fully compliant with FMS policy "
                    f"'{policy_name}' ({policy_type}). "
                    f"No violating resources found."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                limit_note = (
                    " (Note: EvaluationLimitExceeded=True — actual count exceeds 100)"
                    if limit_exceeded else ""
                )
                evidence = (
                    f"Account '{member_account}' is NON_COMPLIANT with FMS policy "
                    f"'{policy_name}' ({policy_type}). "
                    f"Violating resources: {total_violators}{limit_note}. "
                    f"Remediation: review the policy compliance detail in the FMS "
                    f"console or call get_compliance_detail for per-resource detail."
                )

            results.append({
                "PolicyId":      policy_id,
                "PolicyName":    policy_name,
                "PolicyType":    policy_type,
                "MemberAccount": member_account,
                "ViolatorCount": str(total_violators),
                "LimitExceeded": str(limit_exceeded),
                "IssueInfo":     "",
                "Status":        status,
                "Evidence":      evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"fms_policy_compliance_{account_id}_{ts}.csv"
    fields   = [
        "Account", "PolicyId", "PolicyName", "PolicyType",
        "MemberAccount", "ViolatorCount", "LimitExceeded",
        "IssueInfo", "Status", "Evidence",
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
        description="Check all FMS policies are compliant for all member accounts"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 64)
    print("CONTROL : All FMS Policies Compliant for All Member Accounts")
    print(f"ACCOUNT : {account_id}  (must be the FMS admin account)")
    print(f"SCOPE   : Global (FMS APIs called via {_FMS_REGION} only)")
    print("=" * 64)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 64)
    print("SUMMARY")
    print("=" * 64)
    print(f"  Control        : All FMS Policies Compliant for All Member Accounts")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}  (policy × account pairs)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 64 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()
