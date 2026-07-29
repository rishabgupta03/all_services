#!/usr/bin/env python3
"""
Control: Service Catalog portfolio is shared only within the AWS
Organization.

Checks every Service Catalog portfolio in every enabled region and verifies
that every account it has been shared with is a member of the caller's AWS
Organization. A portfolio shared with any account outside the organization
is non-compliant.

This requires organizations:ListAccounts, which only succeeds when called
from the Organizations management account (or a delegated administrator
account). If that call fails, portfolio sharing cannot be verified against
organization membership and every portfolio is marked SKIPPED.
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
    """
    Returns a set of AWS account IDs belonging to the caller's AWS
    Organization, or None if the org's account list could not be
    determined (not in an org, or insufficient permissions).
    """
    try:
        orgs = session.client("organizations", region_name="us-east-1")
        paginator = orgs.get_paginator("list_accounts")
        account_ids = set()
        for page in paginator.paginate():
            for acct in page.get("Accounts", []):
                account_ids.add(acct.get("Id"))
        return account_ids
    except ClientError:
        return None


def get_portfolio_shared_accounts(sc, portfolio_id):
    """Returns the list of account IDs a portfolio has been shared with."""
    account_ids = []
    page_token = None
    while True:
        kwargs = {"PortfolioId": portfolio_id}
        if page_token:
            kwargs["PageToken"] = page_token
        response = sc.list_portfolio_access(**kwargs)
        account_ids.extend(response.get("AccountIds", []))
        page_token = response.get("NextPageToken")
        if not page_token:
            break
    return account_ids


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print("\nDetermining AWS Organization membership...\n")
    org_account_ids = get_org_account_ids(session)

    if org_account_ids is None:
        print(
            "Could not retrieve AWS Organization account list "
            "(not in an org, or insufficient permissions - "
            "organizations:ListAccounts requires the management or a delegated admin account). "
            "All portfolios will be marked SKIPPED.\n"
        )

    print(f"Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            sc = session.client("servicecatalog", region_name=region)
            paginator = sc.get_paginator("list_portfolios")
            portfolios = []
            for page in paginator.paginate():
                portfolios.extend(page.get("PortfolioDetails", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "PortfolioId": "N/A",
                "PortfolioArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for portfolio in portfolios:
            total_checked += 1
            portfolio_id = portfolio.get("Id", "N/A")
            portfolio_arn = portfolio.get("ARN", "N/A")
            portfolio_name = portfolio.get("DisplayName", "N/A")

            if org_account_ids is None:
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "PortfolioId": f"{portfolio_id} ({portfolio_name})",
                    "PortfolioArn": portfolio_arn,
                    "Status": "SKIPPED",
                    "Evidence": "Organization account list unavailable - cannot verify sharing scope"
                })
                continue

            try:
                shared_accounts = get_portfolio_shared_accounts(sc, portfolio_id)
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "PortfolioId": f"{portfolio_id} ({portfolio_name})",
                    "PortfolioArn": portfolio_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            if not shared_accounts:
                status = "COMPLIANT"
                compliant += 1
                evidence = "Portfolio is not shared with any other account"
            else:
                external_accounts = [
                    acct for acct in shared_accounts if acct not in org_account_ids
                ]
                if not external_accounts:
                    status = "COMPLIANT"
                    compliant += 1
                    evidence = (
                        f"Shared with {len(shared_accounts)} account(s), "
                        f"all members of the AWS Organization"
                    )
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1
                    evidence = (
                        f"Shared with account(s) outside the AWS Organization: "
                        f"{', '.join(external_accounts)}"
                    )

            results.append({
                "Region": region,
                "PortfolioId": f"{portfolio_id} ({portfolio_name})",
                "PortfolioArn": portfolio_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"servicecatalog_org_only_sharing_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "PortfolioId", "PortfolioArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "PortfolioId": row["PortfolioId"],
                "PortfolioArn": row["PortfolioArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check Service Catalog portfolios are shared only within the AWS Organization."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "Service Catalog - Portfolio Shared Only Within AWS Organization"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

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
