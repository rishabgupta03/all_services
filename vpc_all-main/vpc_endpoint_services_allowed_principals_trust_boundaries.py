#!/usr/bin/env python3
"""
Control : VPC endpoint service allows only trusted principals or none

Logic   :
  For every VPC endpoint service owned by this account in every enabled
  region, check that NO principal of type "All" (wildcard) is allowed.

  AllowedPrincipals is empty               → COMPLIANT ✅
    (no one can connect — most restrictive)
  AllowedPrincipals contains only specific
    Account/User/Role/OrganizationUnit ARNs → COMPLIANT ✅
    (only trusted principals allowed)
  AllowedPrincipals contains PrincipalType
    = "All" OR Principal = "*"             → NON_COMPLIANT ❌
    (service is public — anyone can connect)

  Why "All" / "*" is NON_COMPLIANT:
    When you grant permissions to all principals (*), the endpoint
    service becomes public. Any AWS account that knows the service
    name can send a connection request. If AcceptanceRequired=False,
    connections are automatically approved — no oversight at all.

  API flow (two-step):
    Step 1: describe_vpc_endpoint_service_configurations
            → ServiceId, ServiceName, AcceptanceRequired per service
    Step 2: describe_vpc_endpoint_service_permissions(ServiceId)
            → AllowedPrincipals list with PrincipalType per service

  Both APIs support NextToken pagination.
  Service states to skip: Deleting, Deleted, Failed

  Endpoint service ARN:
    arn:aws:ec2:{region}:{account}:vpc-endpoint-service/{service-id}
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "VPC endpoint service allows only trusted principals or none"
SKIP_STATES  = {"deleting", "deleted", "failed"}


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
def list_all_endpoint_services(client):
    """
    Paginate describe_vpc_endpoint_service_configurations.
    Returns all endpoint service configs owned by this account.
    """
    services  = []
    paginator = client.get_paginator(
        "describe_vpc_endpoint_service_configurations")
    for page in paginator.paginate():
        services.extend(page.get("ServiceConfigurations", []))
    return services


def list_all_allowed_principals(client, service_id):
    """
    Paginate describe_vpc_endpoint_service_permissions.
    Returns all AllowedPrincipals for a given service.
    """
    principals = []
    kwargs     = {"ServiceId": service_id}
    while True:
        resp = client.describe_vpc_endpoint_service_permissions(**kwargs)
        principals.extend(resp.get("AllowedPrincipals", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
        kwargs["NextToken"] = next_token
    return principals


def is_wildcard_principal(principal_entry):
    """
    Returns True if this principal entry grants access to everyone.
    PrincipalType = "All" OR Principal = "*"
    """
    p_type = principal_entry.get("PrincipalType", "")
    p_arn  = principal_entry.get("Principal", "")
    return p_type == "All" or p_arn.strip() == "*"


def get_service_name_tag(tags):
    """Extract Name tag value."""
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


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
            client   = session.client("ec2", region_name=region)
            services = list_all_endpoint_services(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append(_row(
                account_id, region, "N/A", "N/A",
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Region access failed: {code}",
            ))
            continue

        if not services:
            continue

        for svc in tqdm(services, desc=f"  {region}", leave=False):
            svc_id          = svc.get("ServiceId", "N/A")
            svc_name        = svc.get("ServiceName", "N/A")
            svc_state       = svc.get("ServiceState", "N/A")
            acceptance_req  = svc.get("AcceptanceRequired", False)
            svc_arn         = (
                f"arn:aws:ec2:{region}:{account_id}"
                f":vpc-endpoint-service/{svc_id}"
            )
            svc_tag_name    = get_service_name_tag(svc.get("Tags", []))

            # Skip services in terminal states
            if svc_state.lower() in SKIP_STATES:
                skipped += 1
                results.append(_row(
                    account_id, region, svc_id, svc_arn,
                    svc_name, svc_tag_name, svc_state,
                    str(acceptance_req), "SKIPPED",
                    f"Service is in '{svc_state}' state — skipping.",
                ))
                continue

            # ── Step 2: get allowed principals ─────────────────────────
            try:
                principals = list_all_allowed_principals(client, svc_id)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                skipped += 1
                results.append(_row(
                    account_id, region, svc_id, svc_arn,
                    svc_name, svc_tag_name, svc_state,
                    str(acceptance_req), "SKIPPED",
                    f"describe_vpc_endpoint_service_permissions "
                    f"failed: {code}",
                ))
                continue

            total_checked += 1

            # Find any wildcard principals
            wildcard_entries = [
                p for p in principals if is_wildcard_principal(p)
            ]
            trusted_entries  = [
                p for p in principals if not is_wildcard_principal(p)
            ]

            # Build principal summary for evidence
            principal_summary = ", ".join(
                f"{p.get('PrincipalType','?')}:"
                f"{p.get('Principal','?')}"
                for p in principals[:5]
            ) + ("..." if len(principals) > 5 else "")

            if not wildcard_entries:
                compliant += 1
                status   = "COMPLIANT"
                if not principals:
                    evidence = (
                        f"Endpoint service '{svc_id}' (service: {svc_name}, "
                        f"state: {svc_state}) has NO allowed principals. "
                        "No external account can connect to this service. "
                        f"AcceptanceRequired={acceptance_req}."
                    )
                else:
                    evidence = (
                        f"Endpoint service '{svc_id}' (service: {svc_name}, "
                        f"state: {svc_state}) has {len(principals)} trusted "
                        f"principal(s) — no wildcard (*) found: "
                        f"{principal_summary}. "
                        f"AcceptanceRequired={acceptance_req}."
                    )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                wildcard_info = ", ".join(
                    f"PrincipalType={w.get('PrincipalType','?')} "
                    f"Principal={w.get('Principal','?')}"
                    for w in wildcard_entries
                )
                acceptance_note = (
                    " AcceptanceRequired=False means connections are "
                    "AUTOMATICALLY APPROVED — critical risk."
                    if not acceptance_req else
                    " AcceptanceRequired=True provides some protection "
                    "but the service should still restrict principals."
                )
                evidence = (
                    f"Endpoint service '{svc_id}' (service: {svc_name}, "
                    f"state: {svc_state}) allows ALL principals "
                    f"(wildcard): {wildcard_info}.{acceptance_note} "
                    "Remove the wildcard principal and add only specific "
                    "trusted account/role ARNs."
                )

            results.append(_row(
                account_id, region, svc_id, svc_arn,
                svc_name, svc_tag_name, svc_state,
                str(acceptance_req), status, evidence,
                principal_count=str(len(principals)),
                wildcard_count=str(len(wildcard_entries)),
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, region, svc_id, svc_arn,
         svc_name, svc_tag_name, svc_state,
         acceptance_req, status, evidence,
         principal_count="N/A", wildcard_count="N/A"):
    return {
        "Account":              account,
        "Region":               region,
        "ServiceId":            svc_id,
        "ResourceArn":          svc_arn,
        "ServiceName":          svc_name,
        "ServiceTagName":       svc_tag_name,
        "ServiceState":         svc_state,
        "AcceptanceRequired":   acceptance_req,
        "PrincipalCount":       principal_count,
        "WildcardPrincipalCount": wildcard_count,
        "Status":               status,
        "Evidence":             evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"vpc_endpoint_service_trusted_principals_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "ServiceId", "ResourceArn",
        "ServiceName", "ServiceTagName", "ServiceState",
        "AcceptanceRequired", "PrincipalCount",
        "WildcardPrincipalCount", "Status", "Evidence",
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
            "Check: VPC endpoint service allows only trusted "
            "principals or none"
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