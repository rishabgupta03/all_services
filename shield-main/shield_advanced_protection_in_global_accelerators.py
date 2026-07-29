#!/usr/bin/env python3
"""
Control : Global Accelerator accelerator is protected by AWS Shield Advanced
Check ID: shield_advanced_protection_in_global_accelerators
Service : AWS Shield Advanced + AWS Global Accelerator
Scope   : Global (us-east-1 only — both services are global)
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "Global Accelerator accelerator is protected by AWS Shield Advanced"
CHECK_ID     = "shield_advanced_protection_in_global_accelerators"
REGION       = "us-east-1"   # Both Shield and Global Accelerator are global services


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
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================
def list_accelerators(ga_client):
    """Return all Global Accelerator accelerators (paginated)."""
    accelerators, token = [], None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp  = ga_client.list_accelerators(**kwargs)
        accelerators.extend(resp.get("Accelerators", []))
        token = resp.get("NextToken")
        if not token:
            break
    return accelerators


def list_shield_protections(shield_client):
    """
    Return a set of resource ARNs that have Shield Advanced protection.
    Returns None if Shield Advanced is not subscribed.
    """
    protected = set()
    token = None
    while True:
        kwargs = {}
        if token:
            kwargs["NextToken"] = token
        try:
            resp  = shield_client.list_protections(**kwargs)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("ResourceNotFoundException", "InvalidOperationException"):
                return None          # Shield not subscribed
            raise
        for p in resp.get("Protections", []):
            protected.add(p["ResourceArn"])
        token = resp.get("NextToken")
        if not token:
            break
    return protected


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)

    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    ga_client     = session.client("globalaccelerator", region_name=REGION)
    shield_client = session.client("shield",            region_name=REGION)

    # ── Fetch Shield protections ────────────────────────────────────────────
    try:
        protected_arns = list_shield_protections(shield_client)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        print(f"[SKIP] Cannot list Shield protections: {code}")
        return results, total_checked, compliant, non_compliant, skipped

    if protected_arns is None:
        print("[SKIP] AWS Shield Advanced is not subscribed in this account.")
        return results, total_checked, compliant, non_compliant, skipped

    # ── Fetch accelerators ──────────────────────────────────────────────────
    try:
        accelerators = list_accelerators(ga_client)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDeniedException", "AuthFailure"):
            skipped += 1
            results.append({
                "Account":      account_id,
                "Region":       REGION,
                "ResourceId":   "N/A",
                "ResourceArn":  "N/A",
                "Status":       "SKIPPED",
                "Evidence":     f"Access denied listing accelerators: {code}",
            })
        else:
            skipped += 1
            results.append({
                "Account":      account_id,
                "Region":       REGION,
                "ResourceId":   "N/A",
                "ResourceArn":  "N/A",
                "Status":       "SKIPPED",
                "Evidence":     f"Error listing accelerators: {code}",
            })
        return results, total_checked, compliant, non_compliant, skipped

    if not accelerators:
        print("No Global Accelerator accelerators found.")
        return results, total_checked, compliant, non_compliant, skipped

    # ── Evaluate each accelerator ───────────────────────────────────────────
    for accel in tqdm(accelerators, desc="Checking Accelerators"):
        total_checked += 1
        arn  = accel.get("AcceleratorArn", "N/A")
        name = accel.get("Name", "N/A")

        if arn in protected_arns:
            status   = "COMPLIANT"
            evidence = "Accelerator has AWS Shield Advanced protection enabled."
            compliant += 1
        else:
            status   = "NON_COMPLIANT"
            evidence = "Accelerator does NOT have AWS Shield Advanced protection."
            non_compliant += 1

        results.append({
            "Account":     account_id,
            "Region":      REGION,
            "ResourceId":  name,
            "ResourceArn": arn,
            "Status":      status,
            "Evidence":    evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"{CHECK_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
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

    print(f"\n{'='*60}")
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print(f"{'='*60}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print(f"\n{'='*60}")
    print(f"  SUMMARY")
    print(f"{'='*60}")
    print(f"  Control      : {CONTROL_NAME}")
    print(f"  Account      : {account_id}")
    print(f"  Total Checked: {total_checked}")
    print(f"  Compliant    : {compliant}")
    print(f"  Non-Compliant: {non_compliant}")
    print(f"  Skipped      : {skipped}")
    print(f"  Overall      : {overall}")
    print(f"  CSV          : {filename}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()