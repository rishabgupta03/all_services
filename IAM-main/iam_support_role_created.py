#!/usr/bin/env python3
"""
Control    : iam_support_role_created
Title      : At least one IAM role has the AWSSupportAccess managed policy attached
Framework  : Standard AUTH / REGIONS / HELPERS / CONTROL LOGIC / CSV / MAIN
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "iam_support_role_created"
SUPPORT_POLICY_ARN = "arn:aws:iam::aws:policy/AWSSupportAccess"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]

        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )

    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
# IAM is a global service - a role's policy attachment is the same no matter
# which region you query from, so we do NOT loop over regions here.
# We keep this section for structural consistency with other scripts.

def get_regions(session):
    """Not used for this control (IAM is global). Kept for pattern consistency."""
    return ["global"]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    """Turn a ClientError into a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
        return "SKIPPED - access denied"
    if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        return "SKIPPED - throttled by AWS API"
    if code == "NoSuchEntity":
        return "SKIPPED - resource not found"
    return f"SKIPPED - AWS error ({code})"


def role_has_support_policy(iam_client, role_name):
    """
    Returns True/False for whether the role has AWSSupportAccess attached,
    or raises ClientError on failure (caller decides how to record it).
    """
    paginator = iam_client.get_paginator("list_attached_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy in page.get("AttachedPolicies", []):
            if policy.get("PolicyArn") == SUPPORT_POLICY_ARN:
                return True
    return False


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session):

    account_id = get_account_id(session)
    iam = session.client("iam")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    matching_roles = []

    # ---- Enumerate all IAM roles ----
    try:
        role_paginator = iam.get_paginator("list_roles")
        all_roles = []
        for page in role_paginator.paginate():
            all_roles.extend(page.get("Roles", []))

    except ClientError as e:
        # If we can't even list roles, the whole control can't be evaluated
        results.append({
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "SKIPPED",
            "Evidence": classify_error(e)
        })
        return results, 1, 0, 0, 1

    # ---- Check each role for the AWSSupportAccess policy ----
    for role in tqdm(all_roles, desc="Checking IAM roles"):
        role_name = role["RoleName"]
        role_arn = role["Arn"]
        total_checked += 1

        try:
            if role_has_support_policy(iam, role_name):
                matching_roles.append((role_name, role_arn))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": "global",
                "ResourceId": role_name,
                "ResourceArn": role_arn,
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })

    # ---- Determine overall control outcome ----
    if matching_roles:
        compliant = len(matching_roles)
        for role_name, role_arn in matching_roles:
            results.append({
                "Region": "global",
                "ResourceId": role_name,
                "ResourceArn": role_arn,
                "Status": "COMPLIANT",
                "Evidence": "Role has AWSSupportAccess managed policy attached"
            })
    else:
        non_compliant = 1
        results.append({
            "Region": "global",
            "ResourceId": "N/A",
            "ResourceArn": "N/A",
            "Status": "NON_COMPLIANT",
            "Evidence": "No IAM role in this account has the AWSSupportAccess "
                        "managed policy attached"
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(account_id, results):
    filename = f"{CONTROL_NAME}_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()

        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description="Check: at least one IAM role has AWSSupportAccess attached")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control        : {CONTROL_NAME}")
    print(f"Account        : {account_id}")
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Generated  : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
