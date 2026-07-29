#!/usr/bin/env python3
"""
Control: CodeBuild project has no sensitive credentials in plaintext
environment variables.

Only environment variables of type PLAINTEXT are a risk - PARAMETER_STORE
and SECRETS_MANAGER types store a reference, not the actual secret value.
Since the API does not tag which plaintext variables are "sensitive," this
is evaluated with a name-based keyword heuristic (matches the approach used
by AWS's own managed credential checks, extended to a broader keyword set).
This is a heuristic, not a content scan of the actual values - a sensitive
value stored under a non-obvious name will not be caught. That limitation
is called out explicitly in the evidence for every NON_COMPLIANT/COMPLIANT
row so reviewers know to spot-check names that don't match the list.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "CodeBuild Project Has No Sensitive Credentials In Plaintext Env Vars"
BATCH_SIZE = 100  # batch_get_projects max names per call

SENSITIVE_KEYWORDS = [
    "PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "APIKEY", "API_KEY",
    "ACCESS_KEY", "ACCESSKEY", "PRIVATE_KEY", "PRIVATEKEY", "CREDENTIAL",
    "AUTH", "CLIENT_SECRET", "CONN_STRING", "CONNECTION_STRING", "SSH_KEY",
    "SIGNING_KEY", "DB_PASSWORD", "CERT",
]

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
        "ResourceNotFoundException": "Project not found (may have been deleted)",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def chunk(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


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


def is_sensitive_name(name):
    upper = (name or "").upper()
    return any(kw in upper for kw in SENSITIVE_KEYWORDS)


def evaluate_project(project):
    """Return (status, evidence) for one CodeBuild project."""
    env_vars = project.get("environment", {}).get("environmentVariables", [])

    if not env_vars:
        return "COMPLIANT", "No environment variables configured"

    plaintext_vars = [v for v in env_vars if v.get("type", "PLAINTEXT") == "PLAINTEXT"]
    flagged = [v.get("name", "N/A") for v in plaintext_vars if is_sensitive_name(v.get("name"))]

    if flagged:
        return "NON_COMPLIANT", (
            f"Plaintext env var(s) with sensitive-looking name(s): {', '.join(flagged)} "
            f"- move to SECRETS_MANAGER or PARAMETER_STORE type. "
            f"(Name-based heuristic - manually verify other plaintext vars too.)"
        )

    return "COMPLIANT", (
        f"No plaintext env vars matched sensitive-name patterns "
        f"({len(plaintext_vars)} plaintext var(s), {len(env_vars) - len(plaintext_vars)} via Secrets Manager/Parameter Store). "
        f"Heuristic only - values were not content-scanned."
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

        if not names:
            continue

        for batch in tqdm(list(chunk(names, BATCH_SIZE)), desc=f"  {region}", leave=False):
            try:
                resp = client.batch_get_projects(names=batch)
            except ClientError as e:
                _, reason = classify_error(e)
                skipped += len(batch)
                for name in batch:
                    results.append({
                        "Region": region, "ProjectName": name, "ProjectArn": "N/A",
                        "Status": "SKIPPED", "Evidence": f"Could not fetch project details: {reason}",
                    })
                continue

            for name in resp.get("projectsNotFound", []):
                skipped += 1
                results.append({
                    "Region": region, "ProjectName": name, "ProjectArn": "N/A",
                    "Status": "SKIPPED", "Evidence": "Project not found (may have been deleted between list and get)",
                })

            for project in resp.get("projects", []):
                total_checked += 1
                project_name = project.get("name", "N/A")
                project_arn = project.get("arn", "N/A")

                try:
                    status, evidence = evaluate_project(project)
                    if status == "COMPLIANT":
                        compliant += 1
                    else:
                        non_compliant += 1
                except Exception as e:
                    status = "SKIPPED"
                    evidence = f"Could not evaluate project: {e}"
                    skipped += 1

                results.append({
                    "Region": region, "ProjectName": project_name, "ProjectArn": project_arn,
                    "Status": status, "Evidence": evidence,
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codebuild_plaintext_credentials_{account_id}_{timestamp}.csv"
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