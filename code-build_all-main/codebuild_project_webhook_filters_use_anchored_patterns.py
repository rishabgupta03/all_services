#!/usr/bin/env python3
"""
Control     : CodeBuild project webhook filters use anchored regex patterns
Description : For every enabled region, checks each CodeBuild project that
              has a webhook configured. A project is compliant only if every
              webhook filter that uses a regex pattern (HEAD_REF, BASE_REF,
              FILE_PATH, COMMIT_MESSAGE, ACTOR_ACCOUNT_ID) has a pattern
              that is anchored at both ends - i.e. starts with '^' and ends
              with '$'. Unanchored patterns like 'main' match any string
              containing 'main' (e.g. 'not-main', 'maintenance-branch'),
              which defeats the intent of branch/path filtering entirely.

              Scope:
              - Projects with no webhook configured -> SKIPPED (out of
                scope), not counted in total_checked.
              - Projects with a webhook but no filter groups -> NON_COMPLIANT
                (opted into webhook-driven builds with zero filtering).
              - EVENT type filters use predefined keywords (PUSH,
                PULL_REQUEST_CREATED, etc.), not regex - anchoring check
                does not apply to them.

              API efficiency: batch_get_projects accepts up to 100 names
              per call - same batching pattern as the other CodeBuild scripts.
"""

import argparse
import csv
import re

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Project Webhook Filters Use Anchored Regex Patterns"
BATCH_SIZE = 100

# These filter types use actual regex patterns - anchoring check applies.
REGEX_FILTER_TYPES = {"HEAD_REF", "BASE_REF", "FILE_PATH", "COMMIT_MESSAGE", "ACTOR_ACCOUNT_ID"}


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


def is_anchored(pattern: str) -> bool:
    """
    Returns True if the pattern is anchored at both start (^) and end ($).
    A properly anchored pattern matches the full string, not a substring.
    """
    return pattern.startswith("^") and pattern.endswith("$")


def find_unanchored_filters(filter_groups: list) -> list:
    """
    Walks all filter groups and returns a list of human-readable descriptions
    of any regex-type filter whose pattern is not fully anchored.
    Returns an empty list if everything is anchored.
    """
    unanchored = []
    for group_idx, group in enumerate(filter_groups, start=1):
        for f in group:
            filter_type = f.get("type", "")
            pattern = (f.get("pattern") or "").strip()
            if filter_type not in REGEX_FILTER_TYPES:
                continue  # EVENT type - not a regex, skip anchoring check
            if not pattern:
                unanchored.append(
                    f"Group {group_idx} / {filter_type}: pattern is empty (unanchored)"
                )
            elif not is_anchored(pattern):
                unanchored.append(
                    f"Group {group_idx} / {filter_type}: '{pattern}' is not anchored"
                )
    return unanchored


def evaluate_project(project: dict):
    """
    Returns (in_scope: bool, status: str, evidence: str).

    in_scope=False means no webhook is configured - the project is written
    to the CSV as SKIPPED but not counted in total_checked.
    """
    webhook = project.get("webhook")
    if not webhook:
        return (
            False,
            "SKIPPED",
            "No webhook configured - not in scope for this control",
        )

    filter_groups = webhook.get("filterGroups") or []
    if not filter_groups:
        return (
            True,
            "NON_COMPLIANT",
            "Webhook is configured but has no filter groups - builds trigger without any filtering",
        )

    unanchored = find_unanchored_filters(filter_groups)
    if unanchored:
        detail = "; ".join(unanchored)
        return (
            True,
            "NON_COMPLIANT",
            f"Unanchored regex pattern(s) found: {detail}",
        )

    return (
        True,
        "COMPLIANT",
        "All webhook filter regex patterns are anchored (start with ^ and end with $)",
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

            in_scope, status, evidence = evaluate_project(project)

            if in_scope:
                total_checked += 1
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1
            # out-of-scope (no webhook) still written to CSV for completeness

            results.append({
                "Region": region, "ResourceId": project_name, "ResourceArn": project_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"codebuild_webhook_anchored_regex_{account_id}.csv"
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
    elif total_checked == 0:
        overall = "NO WEBHOOK-ENABLED PROJECTS FOUND IN ANY REGION"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}  (webhook-enabled projects only)")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()