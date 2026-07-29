#!/usr/bin/env python3
"""
Control: SSM document is not public and is shared only with trusted AWS
accounts.

Checks every customer-owned (Self-owned) SSM document in every enabled
region and verifies:
  1. The document is not shared publicly (AccountId "all").
  2. Every account it IS shared with is on a "trusted" list, defined as:
       - accounts in the caller's AWS Organization (if determinable via
         organizations:ListAccounts), PLUS
       - any additional account IDs passed via --trusted-accounts.

If neither the organization account list nor --trusted-accounts can
establish a trusted set, sharing cannot be verified and documents with any
sharing are marked SKIPPED rather than guessed at.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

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
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


def get_org_account_ids(session):
    """Returns a set of org account IDs, or an empty set if unavailable."""
    try:
        orgs = session.client("organizations", region_name="us-east-1")
        paginator = orgs.get_paginator("list_accounts")
        account_ids = set()
        for page in paginator.paginate():
            for acct in page.get("Accounts", []):
                account_ids.add(acct.get("Id"))
        return account_ids
    except ClientError:
        return set()


def get_shared_accounts(ssm, doc_name):
    """Returns the list of AccountIds an SSM document is shared with."""
    account_ids = []
    next_token = None
    while True:
        kwargs = {"Name": doc_name, "PermissionType": "Share"}
        if next_token:
            kwargs["NextToken"] = next_token
        response = ssm.describe_document_permission(**kwargs)
        account_ids.extend(response.get("AccountIds", []))
        next_token = response.get("NextToken")
        if not next_token:
            break
    return account_ids


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, extra_trusted_accounts=None):
    account_id = get_account_id(session)
    regions = get_regions(session)
    extra_trusted_accounts = set(extra_trusted_accounts or [])

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nDetermining trusted account list...\n")
    org_account_ids = get_org_account_ids(session)
    trusted_accounts = org_account_ids | extra_trusted_accounts
    have_trust_source = bool(trusted_accounts)

    if not have_trust_source:
        print(
            "No trusted account source available (no AWS Organization access and no "
            "--trusted-accounts provided). Documents with any sharing will be marked SKIPPED.\n"
        )

    print(f"Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ssm = session.client("ssm", region_name=region)
            paginator = ssm.get_paginator("list_documents")
            documents = []
            for page in paginator.paginate(
                Filters=[{"Key": "Owner", "Values": ["Self"]}]
            ):
                documents.extend(page.get("DocumentIdentifiers", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "DocumentName": "N/A",
                "DocumentArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for doc in documents:
            total_checked += 1
            doc_name = doc.get("Name", "N/A")
            doc_arn = f"arn:aws:ssm:{region}:{account_id}:document/{doc_name}"

            try:
                shared_accounts = get_shared_accounts(ssm, doc_name)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "DocumentName": doc_name,
                    "DocumentArn": doc_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            # --- Public sharing is always non-compliant, regardless of trust list ---
            if "all" in shared_accounts:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "Document is shared publicly (AccountId: 'all')"
                results.append({
                    "Region": region,
                    "DocumentName": doc_name,
                    "DocumentArn": doc_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            if not shared_accounts:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Document is not shared with any other account"
                results.append({
                    "Region": region,
                    "DocumentName": doc_name,
                    "DocumentArn": doc_arn,
                    "Status": status,
                    "Evidence": evidence
                })
                continue

            if not have_trust_source:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "DocumentName": doc_name,
                    "DocumentArn": doc_arn,
                    "Status": "SKIPPED",
                    "Evidence": (
                        f"Document is shared with {len(shared_accounts)} account(s) but no "
                        f"trusted account source is available to verify them"
                    )
                })
                continue

            untrusted_accounts = [acct for acct in shared_accounts if acct not in trusted_accounts]

            if not untrusted_accounts:
                status = "COMPLIANT"
                compliant += 1
                evidence = f"Shared with {len(shared_accounts)} account(s), all on the trusted list"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = f"Shared with untrusted account(s): {', '.join(untrusted_accounts)}"

            results.append({
                "Region": region,
                "DocumentName": doc_name,
                "DocumentArn": doc_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"ssm_document_trusted_sharing_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "DocumentName", "DocumentArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "DocumentName": row["DocumentName"],
                "DocumentArn": row["DocumentArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check SSM documents are not public and are shared only with trusted AWS accounts."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    parser.add_argument(
        "--trusted-accounts",
        help="Comma-separated list of additional trusted AWS account IDs (beyond org membership)",
        default=""
    )
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    extra_trusted = [a.strip() for a in args.trusted_accounts.split(",") if a.strip()]

    control_name = "SSM - Document Is Not Public and Shared Only With Trusted Accounts"

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, extra_trusted_accounts=extra_trusted
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()