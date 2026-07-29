#!/usr/bin/env python3
"""
Control : Cognito user pool has advanced security enforced with full-function mode

Logic   :
  For every Cognito User Pool in every enabled region,
  UserPoolAddOns.AdvancedSecurityMode must be ENFORCED.

  What the modes mean:
    OFF      → Threat protection completely disabled. No monitoring,
               no automatic responses. Default for older pools.
    AUDIT    → Monitoring only (logs risky sign-ins, assigns risk levels)
               but takes NO automatic action. Logs only.
    ENFORCED → Full-function mode. Monitors AND automatically responds
               to risky activity (blocks suspicious logins, notifies
               users of compromised passwords, etc.)

  Compliance logic:
    ENFORCED               → COMPLIANT   ✅
    AUDIT                  → NON_COMPLIANT ❌ (monitoring only, no protection)
    OFF                    → NON_COMPLIANT ❌ (completely disabled)
    UserPoolAddOns absent  → NON_COMPLIANT ❌ (never configured = OFF)

  API flow (two-step):
    Step 1: list_user_pools(MaxResults=60)  → get pool IDs and names
    Step 2: describe_user_pool(UserPoolId)  → get full config including
                                              UserPoolAddOns.AdvancedSecurityMode

  Note: list_user_pools requires MaxResults explicitly (1-60).
        ARN is returned directly from describe_user_pool response.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME    = ("Cognito user pool has advanced security enforced "
                   "with full-function mode")
REQUIRED_MODE   = "ENFORCED"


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
def list_all_user_pools(client):
    """
    Paginate list_user_pools manually using NextToken.
    MaxResults is REQUIRED by the API (1-60).
    Returns list of {Id, Name} dicts.
    """
    pools  = []
    kwargs = {"MaxResults": 60}
    while True:
        resp = client.list_user_pools(**kwargs)
        pools.extend(resp.get("UserPools", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
        kwargs["NextToken"] = next_token
    return pools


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
            client = session.client("cognito-idp", region_name=region)
            pools  = list_all_user_pools(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A", "N/A",
                "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not pools:
            continue

        for pool in tqdm(pools, desc=f"  {region}", leave=False):
            pool_id   = pool.get("Id", "N/A")
            pool_name = pool.get("Name", "N/A")

            try:
                detail    = client.describe_user_pool(UserPoolId=pool_id)
                pool_detail = detail.get("UserPool", {})
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, pool_name, pool_id, "N/A",
                    "N/A", "SKIPPED",
                    f"describe_user_pool failed: {code}",
                ))
                continue

            pool_arn   = pool_detail.get("Arn", "N/A")
            add_ons    = pool_detail.get("UserPoolAddOns")
            adv_mode   = add_ons.get("AdvancedSecurityMode") if add_ons else None

            total_checked += 1

            # ── ENFORCED → COMPLIANT ───────────────────────────────────
            if adv_mode == REQUIRED_MODE:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"AdvancedSecurityMode=ENFORCED — full-function threat "
                    f"protection is active for user pool '{pool_name}' "
                    f"(id: {pool_id}). Cognito automatically responds to "
                    "risky sign-ins and compromised passwords."
                )

            # ── AUDIT → NON_COMPLIANT (monitoring only, no enforcement) ─
            elif adv_mode == "AUDIT":
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"AdvancedSecurityMode=AUDIT for user pool '{pool_name}' "
                    f"(id: {pool_id}). The pool monitors threat activity and "
                    "generates logs but does NOT automatically block or respond "
                    "to suspicious sign-ins. Change mode to ENFORCED to enable "
                    "full-function protection."
                )

            # ── OFF or absent → NON_COMPLIANT (disabled) ──────────────
            elif adv_mode == "OFF" or adv_mode is None:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                if adv_mode is None:
                    reason = (
                        "UserPoolAddOns not configured — advanced security "
                        "has never been enabled (equivalent to OFF)"
                    )
                else:
                    reason = "AdvancedSecurityMode=OFF — threat protection is disabled"
                evidence = (
                    f"{reason} for user pool '{pool_name}' (id: {pool_id}). "
                    "Enable and set to ENFORCED to activate full-function "
                    "threat protection including automatic responses to "
                    "compromised credentials and risky sign-ins."
                )

            # ── Unknown value — surface it clearly ────────────────────
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"AdvancedSecurityMode='{adv_mode}' is an unrecognised "
                    f"value for user pool '{pool_name}' (id: {pool_id}). "
                    "Expected ENFORCED. Manual review required."
                )

            results.append(_row(
                account_id, region, pool_name, pool_id, pool_arn,
                adv_mode if adv_mode else "NOT_CONFIGURED",
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, pool_name, pool_id, pool_arn,
         adv_mode, status, evidence):
    return {
        "Account":              account,
        "Region":               region,
        "UserPoolName":         pool_name,
        "UserPoolId":           pool_id,
        "ResourceArn":          pool_arn,
        "AdvancedSecurityMode": adv_mode,
        "Status":               status,
        "Evidence":             evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"cognito_user_pool_advanced_security_enforced_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "UserPoolName", "UserPoolId",
        "ResourceArn", "AdvancedSecurityMode", "Status", "Evidence",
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
        description=(
            "Check: Cognito user pool advanced security mode is ENFORCED"
        )
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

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