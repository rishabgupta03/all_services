#!/usr/bin/env python3
"""
Control     : CodePipeline should use private repository source with
              authenticated connection
Description : For every enabled region, checks every source-category action
              across all stages of each CodePipeline pipeline. A pipeline
              is compliant only if all its source actions use providers that
              are private and properly authenticated:

              COMPLIANT providers:
              - CodeCommit          (IAM-authenticated, AWS-native)
              - CodeStarSourceConnection (GitHub/GitLab/Bitbucket via
                                    AWS-managed OAuth connections)
              - S3                  (IAM-authenticated)
              - ECR                 (IAM-authenticated)

              NON_COMPLIANT providers:
              - GitHub (legacy v1)  (personal OAuth token stored directly
                                    in the pipeline; AWS has deprecated
                                    this in favour of CodeStarSourceConnection
                                    due to weaker access controls)

              If a single pipeline has multiple source actions and any one
              of them uses a non-compliant provider, the whole pipeline is
              NON_COMPLIANT. Evidence names the exact stage and action that
              failed so the fix is immediately actionable.

              Note: CodePipeline has no batch-describe API - this script
              makes one get_pipeline call per pipeline. Expect API call
              volume proportional to total pipeline count.
"""

import argparse
import csv

import boto3
from boto3 import Session
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = "CodePipeline Should Use Private Repository Source With Authenticated Connection"

# Providers that are private and properly authenticated
COMPLIANT_PROVIDERS = {"CodeCommit", "CodeStarSourceConnection", "S3", "ECR"}

# Providers that are legacy / use personal tokens / deprecated by AWS
NON_COMPLIANT_PROVIDERS = {"GitHub"}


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
        return f"Client/connection error{where}: {e.__class__.__name__}"
    return f"Unexpected error{where}: {e.__class__.__name__}: {e}"


def list_pipeline_names(codepipeline_client) -> list:
    """Paginate list_pipelines - returns names only."""
    paginator = codepipeline_client.get_paginator("list_pipelines")
    names = []
    for page in paginator.paginate():
        names.extend(p["name"] for p in page.get("pipelines", []))
    return names


def get_source_actions(pipeline_detail: dict) -> list:
    """
    Walks all stages and returns a flat list of
    (stage_name, action_name, provider) for every Source-category action.
    """
    source_actions = []
    for stage in pipeline_detail.get("pipeline", {}).get("stages", []):
        stage_name = stage.get("name", "unknown-stage")
        for action in stage.get("actions", []):
            action_type = action.get("actionTypeId", {})
            if action_type.get("category") == "Source":
                source_actions.append((
                    stage_name,
                    action.get("name", "unknown-action"),
                    action_type.get("provider", "unknown"),
                ))
    return source_actions


def evaluate_pipeline(pipeline_detail: dict):
    """
    Returns (status: str, evidence: str).

    Evaluates all source actions in the pipeline. A single non-compliant
    source provider fails the entire pipeline. Evidence names every
    offending stage/action so nothing is ambiguous.
    """
    source_actions = get_source_actions(pipeline_detail)

    if not source_actions:
        return (
            "SKIPPED",
            "No Source-category actions found in any stage",
        )

    non_compliant_findings = []
    unknown_providers = []

    for stage_name, action_name, provider in source_actions:
        if provider in NON_COMPLIANT_PROVIDERS:
            non_compliant_findings.append(
                f"Stage '{stage_name}' / action '{action_name}' uses legacy "
                f"'{provider}' provider (personal OAuth token - deprecated; "
                f"use CodeStarSourceConnection instead)"
            )
        elif provider not in COMPLIANT_PROVIDERS:
            unknown_providers.append(
                f"Stage '{stage_name}' / action '{action_name}' uses "
                f"unrecognised provider '{provider}'"
            )

    if non_compliant_findings:
        return (
            "NON_COMPLIANT",
            "; ".join(non_compliant_findings),
        )

    if unknown_providers:
        # Unrecognised provider - can't assert compliance, mark for review
        return (
            "SKIPPED",
            "Unrecognised source provider(s) - manual review required: "
            + "; ".join(unknown_providers),
        )

    providers_used = ", ".join(sorted({p for _, _, p in source_actions}))
    return (
        "COMPLIANT",
        f"All source actions use authenticated private providers ({providers_used})",
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session: Session):
    account_id = get_account_id(session)
    regions = get_service_regions(session, "codepipeline")

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to scan : {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            codepipeline = session.client("codepipeline", region_name=region)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "boto3 client creation"),
            })
            continue

        try:
            pipeline_names = list_pipeline_names(codepipeline)
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceId": "N/A", "ResourceArn": "N/A",
                "Status": "SKIPPED", "Evidence": explain_error(e, "codepipeline:ListPipelines"),
            })
            continue

        for pipeline_name in pipeline_names:
            pipeline_arn = (
                f"arn:aws:codepipeline:{region}:{account_id}:pipeline/{pipeline_name}"
            )

            try:
                pipeline_detail = codepipeline.get_pipeline(name=pipeline_name)
            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": pipeline_name,
                    "ResourceArn": pipeline_arn, "Status": "SKIPPED",
                    "Evidence": explain_error(e, "codepipeline:GetPipeline"),
                })
                continue

            status, evidence = evaluate_pipeline(pipeline_detail)
            total_checked += 1

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1
                total_checked -= 1  # unevaluable - remove from checked count

            results.append({
                "Region": region, "ResourceId": pipeline_name,
                "ResourceArn": pipeline_arn, "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"codepipeline_private_authenticated_source_{account_id}.csv"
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
