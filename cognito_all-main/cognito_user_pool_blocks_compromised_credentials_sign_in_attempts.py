#!/usr/bin/env python3
"""
Control : Cognito user pool blocks sign-in attempts with suspected
          compromised credentials

Logic   : THREE conditions must ALL be true for COMPLIANT:

  1. AdvancedSecurityMode = ENFORCED
     (from describe_user_pool → UserPool.UserPoolAddOns.AdvancedSecurityMode)
     Threat protection must be in full-function mode. AUDIT mode only logs
     but does NOT block. OFF means completely disabled.

  2. CompromisedCredentialsRiskConfiguration.Actions.EventAction = BLOCK
     (from describe_risk_configuration)
     The action when compromised credentials are detected must be BLOCK,
     not NO_ACTION.

  3. CompromisedCredentialsRiskConfiguration.EventFilter includes SIGN_IN
     (from describe_risk_configuration)
     The BLOCK action must specifically cover sign-in events.
     EventFilter can include: SIGN_IN, PASSWORD_CHANGE, SIGN_UP
     If EventFilter is empty/absent it means all events (defaults to all)
     which also covers SIGN_IN — treat as compliant for filter check.

  If ANY of the three fails → NON_COMPLIANT
  All three pass            → COMPLIANT
  API access denied         → SKIPPED

  API flow (three-step):
    Step 1: list_user_pools           → get pool IDs (MaxResults required)
    Step 2: describe_user_pool        → get AdvancedSecurityMode
    Step 3: describe_risk_configuration → get CompromisedCredentials config
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = ("Cognito user pool blocks sign-in attempts with "
                "suspected compromised credentials")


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
    Paginate list_user_pools manually. MaxResults is REQUIRED (1-60).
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


def get_advanced_security_mode(client, pool_id):
    """
    Returns (adv_mode, pool_arn) from describe_user_pool.
    adv_mode is None if UserPoolAddOns not configured.
    """
    detail    = client.describe_user_pool(UserPoolId=pool_id)
    pool      = detail.get("UserPool", {})
    add_ons   = pool.get("UserPoolAddOns")
    adv_mode  = add_ons.get("AdvancedSecurityMode") if add_ons else None
    pool_arn  = pool.get("Arn", "N/A")
    return adv_mode, pool_arn


def get_compromised_credentials_config(client, pool_id):
    """
    Returns (event_action, event_filter_list, config_present).
    Uses describe_risk_configuration at pool level (no ClientId = pool-level).
    event_action     : 'BLOCK' | 'NO_ACTION' | None
    event_filter     : list of event types or [] (empty = all events)
    config_present   : True if CompromisedCredentialsRiskConfiguration exists
    """
    resp   = client.describe_risk_configuration(UserPoolId=pool_id)
    risk   = resp.get("RiskConfiguration", {})
    cc     = risk.get("CompromisedCredentialsRiskConfiguration")
    if not cc:
        return None, [], False
    event_action = cc.get("Actions", {}).get("EventAction")
    event_filter = cc.get("EventFilter", [])
    return event_action, event_filter, True


def evaluate_pool(adv_mode, event_action, event_filter,
                  config_present, pool_name, pool_id):
    """
    Returns (status, evidence, detail_dict) after checking all 3 conditions.
    """
    failures = []
    details  = {}

    # ── Check 1: AdvancedSecurityMode must be ENFORCED ────────────────
    details["AdvancedSecurityMode"] = adv_mode or "NOT_CONFIGURED"
    if adv_mode != "ENFORCED":
        if adv_mode == "AUDIT":
            failures.append(
                "AdvancedSecurityMode=AUDIT (monitoring only — "
                "does not block, must be ENFORCED)"
            )
        else:
            failures.append(
                f"AdvancedSecurityMode={adv_mode or 'NOT_CONFIGURED'} "
                "(threat protection not in full-function mode)"
            )

    # ── Check 2: CompromisedCredentials config must exist with BLOCK ──
    details["CompromisedCredentialsConfigured"] = str(config_present)
    details["EventAction"] = event_action or "NOT_CONFIGURED"
    if not config_present:
        failures.append(
            "CompromisedCredentialsRiskConfiguration not configured "
            "(no action defined for compromised credentials)"
        )
    elif event_action != "BLOCK":
        failures.append(
            f"EventAction={event_action} — compromised credentials are "
            "detected but not blocked (must be BLOCK)"
        )

    # ── Check 3: EventFilter must include SIGN_IN (or be empty = all) ─
    # Empty EventFilter means ALL events including SIGN_IN → compliant
    details["EventFilter"] = (
        ", ".join(event_filter) if event_filter else "ALL (default)"
    )
    if config_present and event_filter and "SIGN_IN" not in event_filter:
        failures.append(
            f"EventFilter={event_filter} does not include SIGN_IN — "
            "compromised credential blocking does not apply to sign-in events"
        )

    if not failures:
        status  = "COMPLIANT"
        evidence = (
            f"All 3 conditions met for pool '{pool_name}' (id: {pool_id}): "
            f"(1) AdvancedSecurityMode=ENFORCED; "
            f"(2) EventAction=BLOCK; "
            f"(3) EventFilter covers SIGN_IN "
            f"({details['EventFilter']}). "
            "Sign-in attempts with compromised credentials are blocked."
        )
    else:
        status  = "NON_COMPLIANT"
        evidence = (
            f"Pool '{pool_name}' (id: {pool_id}) fails "
            f"{len(failures)} condition(s): "
            + " | ".join(failures)
            + ". Fix all conditions to block compromised credential sign-ins."
        )

    return status, evidence, details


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
                    "N/A", "N/A", "N/A", "SKIPPED",
                    f"describe_user_pool failed: {code}",
                ))
                continue

            # ── Step 3: describe_risk_configuration ────────────────────
            try:
                event_action, event_filter, config_present = \
                    get_compromised_credentials_config(client, pool_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                # UserPoolAddOnNotEnabledException means adv security OFF
                if code == "UserPoolAddOnNotEnabledException":
                    event_action    = None
                    event_filter    = []
                    config_present  = False
                else:
                    skipped += 1
                    results.append(_row(
                        account_id, region, pool_name, pool_id, pool_arn,
                        adv_mode or "N/A", "N/A", "N/A", "SKIPPED",
                        f"describe_risk_configuration failed: {code}",
                    ))
                    continue

            # ── Evaluate all 3 conditions ──────────────────────────────
            status, evidence, details = evaluate_pool(
                adv_mode, event_action, event_filter,
                config_present, pool_name, pool_id,
            )

            total_checked += 1
            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append(_row(
                account_id, region, pool_name, pool_id, pool_arn,
                details["AdvancedSecurityMode"],
                details["EventAction"],
                details["EventFilter"],
                status, evidence,
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, pool_name, pool_id, pool_arn,
         adv_mode, event_action, event_filter, status, evidence):
    return {
        "Account":              account,
        "Region":               region,
        "UserPoolName":         pool_name,
        "UserPoolId":           pool_id,
        "ResourceArn":          pool_arn,
        "AdvancedSecurityMode": adv_mode,
        "EventAction":          event_action,
        "EventFilter":          event_filter,
        "Status":               status,
        "Evidence":             evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"cognito_user_pool_blocks_compromised_credentials_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "UserPoolName", "UserPoolId",
        "ResourceArn", "AdvancedSecurityMode", "EventAction",
        "EventFilter", "Status", "Evidence",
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
            "Check: Cognito user pool blocks sign-in with "
            "compromised credentials"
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