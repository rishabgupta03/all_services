#!/usr/bin/env python3
"""
Control: CodeBuild project has been invoked (built) in the last 90 days.
Uses list_builds_for_project (sorted descending) to find the most recent
build ID, then batch_get_builds to read its startTime. A project with no
build history at all is treated as NON_COMPLIANT (stale/unused), not
SKIPPED, since that is exactly what this control is meant to surface.
"""

import argparse
import csv
import sys
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Project Invoked In Last 90 Days"
STALE_DAYS_THRESHOLD = 90

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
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
def classify_error(e):
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "InvalidClientTokenId": "Invalid/expired credentials for this region",
        "ResourceNotFoundException": "Project or build not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def list_all_project_names(client):
    """Manually paginate list_projects via nextToken."""
    names = []
    next_token = None
    while True:
        kwargs = {"nextToken": next_token} if next_token else {}
        resp = client.list_projects(**kwargs)
        names.extend(resp.get("projects", []))
        next_token = resp.get("nextToken")
        if not next_token:
            break
    return names


def build_project_arn(region, account_id, name):
    return f"arn:aws:codebuild:{region}:{account_id}:project/{name}"


def evaluate_project(client, name, cutoff):
    """Return (status, evidence) for one CodeBuild project's invocation recency."""
    resp = client.list_builds_for_project(projectName=name, sortOrder="DESCENDING")
    ids = resp.get("ids", [])

    if not ids:
        return "NON_COMPLIANT", "No build history found - project has never been invoked"

    most_recent_id = ids[0]
    builds_resp = client.batch_get_builds(ids=[most_recent_id])
    builds = builds_resp.get("builds", [])
    if not builds:
        return "SKIPPED", f"Could not retrieve details for most recent build '{most_recent_id}'"

    start_time = builds[0].get("startTime")
    if not start_time:
        return "SKIPPED", f"Most recent build '{most_recent_id}' has no recorded start time"

    days_ago = (datetime.now(timezone.utc) - start_time).days
    when = start_time.strftime("%Y-%m-%d")

    if start_time >= cutoff:
        return "COMPLIANT", f"Last invoked {days_ago} day(s) ago (build {most_recent_id}, started {when})"

    return "NON_COMPLIANT", (
        f"Last invoked {days_ago} day(s) ago (build {most_recent_id}, started {when}) "
        f"- exceeds {STALE_DAYS_THRESHOLD}-day threshold"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=STALE_DAYS_THRESHOLD)

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("codebuild", region_name=region)
            names = list_all_project_names(client)
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "CodeBuild endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "ProjectName": "N/A", "ProjectArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "ProjectName": "N/A", "ProjectArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for name in tqdm(names, desc=f"  {region}", leave=False):
            total_checked += 1
            project_arn = build_project_arn(region, account_id, name)

            try:
                status, evidence = evaluate_project(client, name, cutoff)
                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1
            except ClientError as e:
                _, reason = classify_error(e)
                status = "SKIPPED"
                evidence = f"Could not evaluate build history: {reason}"
                skipped += 1
            except Exception as e:
                status = "SKIPPED"
                evidence = f"Could not evaluate project: {e}"
                skipped += 1

            results.append({
                "Region": region, "ProjectName": name, "ProjectArn": project_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codebuild_recent_invocation_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ProjectName", "ProjectArn", "Status", "Evidence"]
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
        regions = get_regions(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()