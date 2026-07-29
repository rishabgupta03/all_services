#!/usr/bin/env python3
"""
Control     : CodeBuild project using GitHub uses an allowed GitHub organization
Description : For every enabled region, checks each CodeBuild project whose
              source type is GITHUB or GITHUB_ENTERPRISE. A project is
              compliant only if the GitHub organization extracted from its
              source URL is in the caller-supplied allowed list.

              Projects with non-GitHub source types (CodeCommit, S3,
              Bitbucket, NO_SOURCE, etc.) are out of scope and marked
              SKIPPED with a clear note - they are not counted in
              total_checked so they do not skew the summary.

              Org comparison is case-insensitive (GitHub org names are
              case-insensitive by design).

              Usage:
                python3 codebuild_github_allowed_org.py \\
                    --allowed-orgs my-org,another-org \\
                    -R arn:aws:iam::123456789012:role/AuditRole

              API efficiency: batch_get_projects accepts up to 100 names
              per call - same batching pattern as the buildspec script.
"""

import argparse
import csv
from urllib.parse import urlparse

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Project Using GitHub Uses An Allowed GitHub Organization"
BATCH_SIZE = 100
GITHUB_SOURCE_TYPES = {"GITHUB", "GITHUB_ENTERPRISE"}


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None) -> Session:
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session: Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session: Session) -> list:
    """All opted-in regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


def get_service_regions(session: Session, service_name: str) -> list:
    """Enabled regions intersected with regions boto3 knows the service has endpoints in."""
    enabled = set(get_regions(session))
    supported = set(session.get_available_regions(service_name))
    return sorted(enabled & supported)


# ==================================================
# HELPERS
# ==================================================
def explain_error(e: Exception, action: str = "") -> str:
    """
    Short, human-readable reason for a skip - names the exact API action that
    failed so a denial is debuggable straight from the CSV, no guessing needed.
    """
    where = f" calling {action}" if action else ""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "ClientError")
        if code in ("AccessDeniedException", "UnauthorizedException", "AccessDenied"):
            return f"Access denied - missing IAM permission for {action or 'this call'}"
        return f"AWS error{where}: {code}"
    if isinstance(e, BotoCoreError):
        return f"Client/connection error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def parse_github_org(url: str):
    """
    Extracts the GitHub organization from a source URL.
    Returns org name (str) on success, None if the URL is malformed or
    has fewer than 2 path segments.

    Examples:
      https://github.com/my-org/my-repo       -> 'my-org'
      https://github.com/my-org/my-repo.git   -> 'my-org'
      https://github.enterprise.com/org/repo  -> 'org'
    """
    try:
        path_parts = [p for p in urlparse(url).path.strip("/").split("/") if p]
        if len(path_parts) >= 2:
            return path_parts[0]
    except Exception:
        pass
    return None


def list_project_names(codebuild_client) -> list:
    """Paginate list_projects - returns names only."""
    paginator = codebuild_client.get_paginator("list_projects")
    names = []
    for page in paginator.paginate():
        names.extend(page.get("projects", []))
    return names


def get_projects_in_batches(codebuild_client, names: list) -> list:
    """
    batch_get_projects accepts up to 100 names per call.
    Returns flat list of project detail dicts across all batches.
    """
    projects = []
    for i in range(0, len(names), BATCH_SIZE):
        batch = names[i: i + BATCH_SIZE]
        response = codebuild_client.batch_get_projects(names=batch)
        projects.extend(response.get("projects", []))
    return projects


def evaluate_project(project: dict, allowed_orgs_lower: set):
    """
    Returns (in_scope: bool, status: str, evidence: str).

    in_scope=False means the project is not a GitHub project and should
    not be counted in total_checked - only written as SKIPPED in the CSV
    so the auditor has a complete picture of all projects.
    """
    project_name = project.get("name", "N/A")
    source = project.get("source") or {}
    source_type = source.get("type", "")
    source_url = source.get("location", "")

    if source_type not in GITHUB_SOURCE_TYPES:
        return (
            False,
            "SKIPPED",
            f"Source type is '{source_type}' - not a GitHub project, out of scope for this control",
        )

    org = parse_github_org(source_url)
    if org is None:
        return (
            True,
            "SKIPPED",
            f"Could not extract GitHub organization from source URL: '{source_url}'",
        )

    if org.lower() in allowed_orgs_lower:
        return (
            True,
            "COMPLIANT",
            f"GitHub organization '{org}' is in the allowed list",
        )

    return (
        True,
        "NON_COMPLIANT",
        f"GitHub organization '{org}' is NOT in the allowed list "
        f"(allowed: {', '.join(sorted(allowed_orgs_lower))})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session, allowed_orgs: list):
    account_id = get_account_id(session)
    regions = get_service_regions(session, "codebuild")

    # Normalise to lowercase set once - comparison is case-insensitive
    allowed_orgs_lower = {org.strip().lower() for org in allowed_orgs if org.strip()}

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan  : {len(regions)}")
    print(f"Allowed orgs     : {', '.join(sorted(allowed_orgs_lower))}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            codebuild = session.client("codebuild", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            project_names = list_project_names(codebuild)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "codebuild:ListProjects"),
            })
            continue

        if not project_names:
            continue

        try:
            projects = get_projects_in_batches(codebuild, project_names)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "codebuild:BatchGetProjects"),
            })
            continue

        for project in projects:
            project_name = project.get("name", "N/A")
            project_arn = project.get("arn") or (
                f"arn:aws:codebuild:{region}:{account_id}:project/{project_name}"
            )

            in_scope, status, evidence = evaluate_project(project, allowed_orgs_lower)

            if in_scope:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    # In-scope but org could not be parsed
                    skipped += 1
            else:
                # Out of scope (non-GitHub) - written to CSV for completeness
                # but not counted in total_checked
                pass

            results.append({
                "Region": region, "ResourceId": project_name, "ResourceArn": project_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"codebuild_github_allowed_org_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"],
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
        "--allowed-orgs",
        required=True,
        help=(
            "Comma-separated list of allowed GitHub organization names "
            "(case-insensitive). Example: --allowed-orgs my-org,another-org"
        ),
    )
    args = parser.parse_args()

    allowed_orgs = [o.strip() for o in args.allowed_orgs.split(",") if o.strip()]
    if not allowed_orgs:
        parser.error("--allowed-orgs must contain at least one organization name")

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, allowed_orgs)
    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif total_checked == 0:
        overall = "NO GITHUB PROJECTS FOUND IN ANY REGION"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (GitHub projects only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()