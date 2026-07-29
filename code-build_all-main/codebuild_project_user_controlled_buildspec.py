#!/usr/bin/env python3
"""
Control     : CodeBuild project does not use a user-controlled build spec file
Description : For every enabled region, checks each CodeBuild project's
              source.buildspec field. A project is compliant only if its
              buildspec is defined inline in the project configuration
              (multi-line YAML string), not as a reference to a file in
              the source repository. If buildspec is empty or a single-line
              string (e.g. 'buildspec.yml' or 'path/to/buildspec.yml'),
              the build instructions are user-controlled via the source
              repo, which is a security risk.

              Detection heuristic:
              - buildspec contains a newline  -> inline YAML   -> COMPLIANT
              - buildspec is empty / None     -> default file  -> NON_COMPLIANT
              - buildspec is a single-liner   -> file path     -> NON_COMPLIANT

              API efficiency: batch_get_projects accepts up to 100 names per
              call so this script batches requests instead of calling
              describe per project - far fewer API calls on large accounts.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Project Does Not Use A User-Controlled Build Spec File"
BATCH_SIZE = 100  # batch_get_projects maximum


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


def buildspec_status(project: dict):
    """
    Returns (is_compliant: bool, detail: str).

    Heuristic:
      buildspec has newline  -> inline YAML declared in project config -> COMPLIANT
      buildspec is empty     -> defaults to buildspec.yml in source   -> NON_COMPLIANT
      buildspec single-liner -> explicit file path in source repo     -> NON_COMPLIANT
    """
    buildspec = (project.get("source") or {}).get("buildspec") or ""
    buildspec = buildspec.strip()

    if not buildspec:
        return False, (
            "buildspec field is empty - CodeBuild defaults to buildspec.yml "
            "in the source repository (user-controlled)"
        )
    if "\n" in buildspec:
        return True, "buildspec is defined inline in the project configuration (not user-controlled)"
    # Single-line non-empty: a file path like 'buildspec.yml' or 'infra/build/buildspec.yml'
    return False, (
        f"buildspec references a file in the source repository: '{buildspec}' "
        "(user-controlled)"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    regions = get_service_regions(session, "codebuild")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)}\n")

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

            total_checked += 1
            is_compliant, detail = buildspec_status(project)

            if is_compliant:
                compliant += 1
                status = "COMPLIANT"
            else:
                non_compliant += 1
                status = "NON_COMPLIANT"

            results.append({
                "Region": region, "ResourceId": project_name, "ResourceArn": project_arn,
                "Status": status, "Evidence": detail,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"codebuild_project_no_user_controlled_buildspec_{account_id}.csv"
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
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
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