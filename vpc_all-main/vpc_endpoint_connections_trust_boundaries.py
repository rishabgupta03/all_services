#!/usr/bin/env python3
"""
Control     : VPC endpoint policy allows access only from trusted AWS accounts
Description : For every enabled region, lists all VPC endpoints and checks
              each endpoint's policy document to verify that every Allow
              statement restricts access to trusted AWS accounts only.

              Policy analysis per Allow statement:
              - Principal "*" or {"AWS": "*"} with no account condition
                → NON_COMPLIANT (unrestricted access to anyone)
              - Principal contains specific account ARNs → each account
                extracted and checked against the trusted list
              - Principal "*" with aws:PrincipalAccount condition →
                condition values checked against the trusted list
              - Principal "*" with aws:PrincipalOrgID condition →
                COMPLIANT (org-level trust, treated as controlled)

              The current account is automatically added to the trusted
              list - an endpoint in your own account is always trusted.

              Endpoints with no custom policy (PolicyDocument absent or
              empty) use the AWS default full-access policy which allows
              "*" - these are flagged NON_COMPLIANT.

              Usage:
                python3 vpc_endpoint_policy_trusted_accounts.py \\
                    --trusted-accounts 111111111111,222222222222 \\
                    -R arn:aws:iam::123456789012:role/AuditRole

              Required IAM permissions:
                ec2:DescribeVpcEndpoints, ec2:DescribeRegions
"""

import argparse
import csv
import json
import re

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "VPC Endpoint Policy Allows Access Only From Trusted AWS Accounts"

# Condition keys that restrict by AWS account
ACCOUNT_CONDITION_KEYS = {
    "aws:principalaccount",
    "aws:sourceaccount",
    "aws:principalarn",
}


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
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session, service_name):
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled   = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e, action=""):
    """
    Short, human-readable reason for a skip - names the exact API action
    that failed so a denial is debuggable straight from the CSV.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Connection/endpoint error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def extract_account_from_arn(arn):
    """
    Extracts the AWS account ID from an ARN string.
    Returns the account ID string or None if not found.

    arn:aws:iam::123456789012:root → "123456789012"
    arn:aws:iam::123456789012:role/foo → "123456789012"
    * → None (wildcard, not an account)
    """
    if not arn or arn == "*":
        return None
    match = re.match(r"arn:[^:]+:[^:]+:[^:]*:(\d{12}):", arn)
    return match.group(1) if match else None


def extract_principals(principal_value):
    """
    Normalises the Principal field (string, list, or dict) into a flat
    list of principal strings for analysis.
    """
    if isinstance(principal_value, str):
        return [principal_value]
    if isinstance(principal_value, list):
        return principal_value
    if isinstance(principal_value, dict):
        principals = []
        for principals_list in principal_value.values():
            if isinstance(principals_list, str):
                principals.append(principals_list)
            elif isinstance(principals_list, list):
                principals.extend(principals_list)
        return principals
    return []


def get_condition_accounts(condition):
    """
    Extracts account IDs from condition block (case-insensitive key match).
    Returns (accounts: set, has_org_condition: bool).

    aws:PrincipalAccount / aws:SourceAccount → explicit account IDs
    aws:PrincipalOrgID → org-level restriction (treated as controlled)
    aws:PrincipalArn → extract account IDs from ARN values
    """
    accounts       = set()
    has_org_cond   = False

    for operator, conditions in condition.items():
        for key, values in conditions.items():
            key_lower = key.lower()

            if "principalorgid" in key_lower or "principalorgpaths" in key_lower:
                has_org_cond = True
                continue

            if key_lower in ACCOUNT_CONDITION_KEYS:
                vals = [values] if isinstance(values, str) else values
                for v in vals:
                    if re.match(r"^\d{12}$", str(v)):
                        accounts.add(str(v))
                    else:
                        acct = extract_account_from_arn(str(v))
                        if acct:
                            accounts.add(acct)

    return accounts, has_org_cond


def analyse_statement(statement, trusted_accounts_lower):
    """
    Returns (is_trusted: bool, finding: str) for a single policy statement.

    Only Allow statements are evaluated - Deny statements are skipped
    since they restrict rather than grant access.
    """
    effect    = statement.get("Effect", "Allow")
    if effect != "Allow":
        return True, "Deny statement - skipped (restricts access)"

    principal       = statement.get("Principal", {})
    condition       = statement.get("Condition", {})
    principals      = extract_principals(principal)
    condition_accounts, has_org_cond = get_condition_accounts(condition)

    # Wildcard principal with org-level condition → controlled
    if ("*" in principals or {"AWS": "*"} == principal) and has_org_cond:
        return True, "Wildcard principal with aws:PrincipalOrgID condition - org-level trust"

    # Wildcard principal with account condition → check those accounts
    if "*" in principals or (isinstance(principal, dict) and "*" in principal.values()):
        if condition_accounts:
            untrusted = condition_accounts - trusted_accounts_lower
            if untrusted:
                return (
                    False,
                    f"Wildcard principal with aws:PrincipalAccount condition "
                    f"referencing untrusted account(s): {', '.join(sorted(untrusted))}",
                )
            return (
                True,
                f"Wildcard principal restricted to trusted account(s) via "
                f"condition: {', '.join(sorted(condition_accounts))}",
            )
        # Wildcard with no account condition → unrestricted
        return (
            False,
            "Principal is '*' with no account-restricting condition - "
            "allows access from any AWS account or unauthenticated caller",
        )

    # Explicit principal ARNs → extract and check each account
    untrusted_principals = []
    trusted_principals   = []
    for p in principals:
        if p == "*":
            untrusted_principals.append("* (wildcard)")
            continue
        account = extract_account_from_arn(p)
        if account:
            if account in trusted_accounts_lower:
                trusted_principals.append(f"{p} (trusted)")
            else:
                untrusted_principals.append(f"{p} (account: {account} NOT in trusted list)")
        else:
            # Non-account principal (e.g. service) - allow
            trusted_principals.append(f"{p} (service principal)")

    if untrusted_principals:
        return (
            False,
            f"Principal(s) from untrusted accounts: "
            f"{'; '.join(untrusted_principals)}",
        )

    return (
        True,
        f"All principals are from trusted accounts: "
        f"{'; '.join(trusted_principals[:5])}"
        + (f" (and {len(trusted_principals)-5} more)" if len(trusted_principals) > 5 else ""),
    )


def evaluate_endpoint_policy(endpoint, trusted_accounts_lower, account_id):
    """
    Returns (status: str, evidence: str).

    Parses the endpoint's policy document and analyses each statement.
    No custom policy (absent/empty) → treated as default full-access → NON_COMPLIANT.
    """
    endpoint_id   = endpoint.get("VpcEndpointId",   "unknown")
    service_name  = endpoint.get("ServiceName",     "unknown")
    endpoint_type = endpoint.get("VpcEndpointType", "unknown")
    policy_doc    = endpoint.get("PolicyDocument",  "")

    context = (
        f"endpoint: {endpoint_id}, service: {service_name}, "
        f"type: {endpoint_type}"
    )

    if not policy_doc or not policy_doc.strip():
        return (
            "NON_COMPLIANT",
            f"No custom policy document - endpoint uses the AWS default "
            f"full-access policy (Principal: '*') which allows access "
            f"from any account | {context}",
        )

    try:
        policy = json.loads(policy_doc)
    except (json.JSONDecodeError, ValueError) as ex:
        return (
            "SKIPPED",
            f"Could not parse policy document: {ex} | {context}",
        )

    statements   = policy.get("Statement", [])
    if not statements:
        return (
            "NON_COMPLIANT",
            f"Policy document has no statements - effectively no access "
            f"control | {context}",
        )

    violations = []
    for i, stmt in enumerate(statements, start=1):
        is_trusted, finding = analyse_statement(stmt, trusted_accounts_lower)
        if not is_trusted:
            stmt_id = stmt.get("Sid", f"Statement {i}")
            violations.append(f"[{stmt_id}]: {finding}")

    if violations:
        return (
            "NON_COMPLIANT",
            f"{len(violations)} policy statement(s) allow access from "
            f"untrusted sources: {'; '.join(violations)} | {context}",
        )

    return (
        "COMPLIANT",
        f"All policy statements restrict access to trusted accounts only "
        f"({len(statements)} statement(s) evaluated) | {context}",
    )


def list_vpc_endpoints(ec2_client):
    """Paginate describe_vpc_endpoints - returns available endpoints only."""
    endpoints = []
    paginator = ec2_client.get_paginator("describe_vpc_endpoints")
    for page in paginator.paginate(
        Filters=[{"Name": "vpc-endpoint-state", "Values": ["available"]}]
    ):
        endpoints.extend(page.get("VpcEndpoints", []))
    return endpoints


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, trusted_accounts):
    account_id = get_account_id(session)

    # Always trust the current account
    trusted_accounts_lower = {a.strip() for a in trusted_accounts}
    trusted_accounts_lower.add(account_id)

    regions       = get_service_regions(session, "ec2")
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    print(f"\nRegions to scan  : {len(regions)}")
    print(f"Trusted accounts : {', '.join(sorted(trusted_accounts_lower))}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ec2 = session.client("ec2", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            endpoints = list_vpc_endpoints(ec2)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": explain_error(e, "ec2:DescribeVpcEndpoints"),
            })
            continue

        for endpoint in endpoints:
            endpoint_id  = endpoint.get("VpcEndpointId", "N/A")
            service_name = endpoint.get("ServiceName",   "unknown")
            resource_arn = (
                f"arn:aws:ec2:{region}:{account_id}:"
                f"vpc-endpoint/{endpoint_id}"
            )

            status, evidence = evaluate_endpoint_policy(
                endpoint, trusted_accounts_lower, account_id
            )

            if status == "SKIPPED":
                skipped += 1
            else:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1

            results.append({
                "Region":      region,
                "ResourceId":  f"{endpoint_id} ({service_name})",
                "ResourceArn": resource_arn,
                "Status":      status,
                "Evidence":    evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"vpc_endpoint_policy_trusted_accounts_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Account", "Region", "ResourceId",
                "ResourceArn", "Status", "Evidence",
            ],
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    parser.add_argument(
        "--trusted-accounts",
        required=True,
        help=(
            "Comma-separated list of trusted AWS account IDs. "
            "The current account is always added automatically. "
            "Example: --trusted-accounts 111111111111,222222222222"
        ),
    )
    args = parser.parse_args()

    trusted_accounts = [
        a.strip() for a in args.trusted_accounts.split(",") if a.strip()
    ]
    if not trusted_accounts:
        parser.error("--trusted-accounts must contain at least one account ID")

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, trusted_accounts
    )

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO VPC ENDPOINTS FOUND"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()