#!/usr/bin/env python3
"""
Control : Amazon Cognito user pool blocks all potential malicious sign-in
          attempts

Logic   : This control uses ADAPTIVE AUTHENTICATION (AccountTakeover
          RiskConfiguration) — NOT compromised credentials.
          Adaptive auth assigns a risk level (Low/Medium/High) to each
          sign-in attempt based on IP reputation, device, location, etc.
          and takes automated action.

          "Blocks ALL potential malicious attempts" means:
            HighAction.EventAction   = BLOCK
            MediumAction.EventAction = BLOCK
            LowAction.EventAction    = BLOCK

          ALL THREE risk levels must be set to BLOCK.
          Any level set to NO_ACTION, MFA_IF_CONFIGURED, or MFA_REQUIRED
          is NON_COMPLIANT because it does not BLOCK — it either allows
          or only challenges the sign-in attempt.

          FOUR conditions must ALL be true:
            1. AdvancedSecurityMode = ENFORCED
               (from describe_user_pool)
            2. AccountTakeoverRiskConfiguration exists
               (from describe_risk_configuration)
            3. HighAction.EventAction   = BLOCK
            4. MediumAction.EventAction = BLOCK
            5. LowAction.EventAction    = BLOCK

          Note: This is different from the previous control which checked
          CompromisedCredentialsRiskConfiguration (known leaked passwords).
          This control checks AccountTakeoverRiskConfiguration (adaptive
          auth / behavioural risk scoring).

  API flow (three-step):
    Step 1: list_user_pools            → pool IDs (MaxResults required)
    Step 2: describe_user_pool         → AdvancedSecurityMode
    Step 3: describe_risk_configuration → AccountTakeoverRiskConfiguration
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = ("Amazon Cognito user pool blocks all potential "
                "malicious sign-in attempts")

RISK_LEVELS = ["LowAction", "MediumAction", "HighAction"]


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
    """MaxResults is REQUIRED (1-60) for list_user_pools."""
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


def get_advanced_security_mode(client, pool_id):
    """Returns (adv_mode, pool_arn)."""
    detail   = client.describe_user_pool(UserPoolId=pool_id)
    pool     = detail.get("UserPool", {})
    add_ons  = pool.get("UserPoolAddOns")
    adv_mode = add_ons.get("AdvancedSecurityMode") if add_ons else None
    return adv_mode, pool.get("Arn", "N/A")


def get_account_takeover_config(client, pool_id):
    """
    Returns (at_config, config_present).
    at_config is the AccountTakeoverRiskConfiguration dict or None.
    Handles UserPoolAddOnNotEnabledException gracefully.
    """
    try:
        resp      = client.describe_risk_configuration(UserPoolId=pool_id)
        risk      = resp.get("RiskConfiguration", {})
        at_config = risk.get("AccountTakeoverRiskConfiguration")
        return at_config, at_config is not None
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "UserPoolAddOnNotEnabledException":
            return None, False
        raise


def evaluate_pool(adv_mode, at_config, config_present,
                  pool_name, pool_id):
    """
    Returns (status, evidence, action_summary).
    Checks all 5 conditions.
    """
    failures      = []
    action_summary = {}

    # ── Condition 1: AdvancedSecurityMode must be ENFORCED ───────────
    if adv_mode != "ENFORCED":
        failures.append(
            f"AdvancedSecurityMode={adv_mode or 'NOT_CONFIGURED'} "
            "(must be ENFORCED for adaptive auth to take any action)"
        )

    # ── Condition 2: AccountTakeoverRiskConfiguration must exist ─────
    if not config_present or not at_config:
        failures.append(
            "AccountTakeoverRiskConfiguration not configured — "
            "no adaptive authentication actions defined for any risk level"
        )
        action_summary = {
            "LowAction":    "NOT_CONFIGURED",
            "MediumAction": "NOT_CONFIGURED",
            "HighAction":   "NOT_CONFIGURED",
        }
    else:
        actions = at_config.get("Actions", {})

        # ── Conditions 3/4/5: Each risk level must be BLOCK ──────────
        for level in RISK_LEVELS:
            level_config = actions.get(level, {})
            action       = level_config.get("EventAction", "NOT_CONFIGURED")
            action_summary[level] = action

            if action != "BLOCK":
                failures.append(
                    f"{level}.EventAction={action} "
                    f"(must be BLOCK — current setting does not "
                    f"fully block this risk level)"
                )

    if not failures:
        status   = "COMPLIANT"
        evidence = (
            f"All conditions met for pool '{pool_name}' (id: {pool_id}): "
            f"AdvancedSecurityMode=ENFORCED; "
            f"LowAction=BLOCK; MediumAction=BLOCK; HighAction=BLOCK. "
            "All potential malicious sign-in attempts are blocked across "
            "all risk levels."
        )
    else:
        status   = "NON_COMPLIANT"
        evidence = (
            f"Pool '{pool_name}' (id: {pool_id}) fails "
            f"{len(failures)} condition(s): "
            + " | ".join(failures)
            + ". Set AdvancedSecurityMode=ENFORCED and all three risk "
            "level actions to BLOCK to comply."
        )

    return status, evidence, action_summary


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
                account_id, region, "N/A", "N/A", "N/A", "N/A",
                "N/A", "N/A", "N/A", "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not pools:
            continue

        for pool in tqdm(pools, desc=f"  {region}", leave=False):
            pool_id   = pool.get("Id", "N/A")
            pool_name = pool.get("Name", "N/A")
            pool_arn  = "N/A"

            # ── Step 2: describe_user_pool ─────────────────────────────
            try:
                adv_mode, pool_arn = get_advanced_security_mode(
                    client, pool_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, pool_name, pool_id, pool_arn,
                    "N/A", "N/A", "N/A", "N/A", "SKIPPED",
                    f"describe_user_pool failed: {code}",
                ))
                continue

            # ── Step 3: describe_risk_configuration ────────────────────
            try:
                at_config, config_present = get_account_takeover_config(
                    client, pool_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, pool_name, pool_id, pool_arn,
                    adv_mode or "N/A", "N/A", "N/A", "N/A", "SKIPPED",
                    f"describe_risk_configuration failed: {code}",
                ))
                continue

            # ── Evaluate all conditions ────────────────────────────────
            status, evidence, action_summary = evaluate_pool(
                adv_mode, at_config, config_present, pool_name, pool_id)

            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append(_row(
                account_id, region, pool_name, pool_id, pool_arn,
                adv_mode or "NOT_CONFIGURED",
                action_summary.get("LowAction",    "N/A"),
                action_summary.get("MediumAction", "N/A"),
                action_summary.get("HighAction",   "N/A"),
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, pool_name, pool_id, pool_arn,
         adv_mode, low_action, medium_action, high_action,
         status, evidence):
    return {
        "Account":              account,
        "Region":               region,
        "UserPoolName":         pool_name,
        "UserPoolId":           pool_id,
        "ResourceArn":          pool_arn,
        "AdvancedSecurityMode": adv_mode,
        "LowRiskAction":        low_action,
        "MediumRiskAction":     medium_action,
        "HighRiskAction":       high_action,
        "Status":               status,
        "Evidence":             evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"cognito_user_pool_blocks_malicious_signin_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "UserPoolName", "UserPoolId",
        "ResourceArn", "AdvancedSecurityMode",
        "LowRiskAction", "MediumRiskAction", "HighRiskAction",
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
        description=(
            "Check: Cognito user pool blocks all potential "
            "malicious sign-in attempts"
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