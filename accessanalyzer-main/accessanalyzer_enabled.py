#!/usr/bin/env python3
"""
CONTROL : IAM Access Analyzer Must Be Enabled in All Active Regions
LOGIC   : For every opted-in region, at least one Analyzer must exist
          with status = ACTIVE (type ACCOUNT or ORGANIZATION).
          If no analyzer exists, or all analyzers are FAILED/DISABLED → NON_COMPLIANT.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="access-analyzer-audit"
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
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]

# ==================================================
# HELPERS
# ==================================================

def get_analyzers(client):
    """Return all analyzers in a region using paginator."""
    analyzers = []
    try:
        paginator = client.get_paginator("list_analyzers")
        for page in paginator.paginate():
            analyzers.extend(page.get("analyzers", []))
    except ClientError:
        raise
    return analyzers


def evaluate_analyzers(analyzers, region, account_id) -> tuple[str, str, str]:
    """
    Given list of analyzers for a region, return (status, analyzer_arn, evidence).

    Decision table
    ──────────────────────────────────────────────────────────────────
    Scenario                              Status         Evidence tag
    ──────────────────────────────────────────────────────────────────
    No analyzers at all                   NON_COMPLIANT  [NOT ENABLED]
    At least one ACTIVE analyzer          COMPLIANT      [ACTIVE]
    Analyzers exist but none ACTIVE       NON_COMPLIANT  [NOT ACTIVE]
    ──────────────────────────────────────────────────────────────────
    """
    if not analyzers:
        return (
            "NON_COMPLIANT",
            "N/A",
            f"[NOT ENABLED] No IAM Access Analyzer exists in region {region}. "
            f"Access Analyzer must be enabled in every active region to detect "
            f"unintended external access to your AWS resources. "
            f"FIX: Go to IAM Access Analyzer console → select region {region} "
            f"→ Create Analyzer (type: Account or Organization)."
        )

    # Check for any ACTIVE analyzer
    active = [a for a in analyzers if a.get("status") == "ACTIVE"]
    if active:
        a = active[0]
        analyzer_type = a.get("type", "UNKNOWN")
        name = a.get("name", "unknown")
        arn = a.get("arn", f"arn:aws:access-analyzer:{region}:{account_id}:analyzer/{name}")
        extra = ""
        if len(active) > 1:
            extra = f" ({len(active)} active analyzers found; reporting first one)"
        return (
            "COMPLIANT",
            arn,
            f"[ACTIVE] IAM Access Analyzer '{name}' (type: {analyzer_type}) is ACTIVE "
            f"in region {region}. It is continuously monitoring resources for unintended "
            f"external access and will raise findings if cross-account or public access "
            f"is detected.{extra}"
        )

    # Analyzers exist but none are ACTIVE
    non_active = [(a.get("name", "?"), a.get("status", "?")) for a in analyzers]
    details = ", ".join(f"{n} → {s}" for n, s in non_active)
    first_arn = analyzers[0].get(
        "arn",
        f"arn:aws:access-analyzer:{region}:{account_id}:analyzer/{analyzers[0].get('name','unknown')}"
    )
    return (
        "NON_COMPLIANT",
        first_arn,
        f"[NOT ACTIVE] IAM Access Analyzer(s) exist in region {region} but none are "
        f"in ACTIVE state. Analyzers found: [{details}]. A non-active analyzer does not "
        f"monitor resources or generate findings. "
        f"FIX: Delete the failed/disabled analyzer and create a new one, or investigate "
        f"why the existing analyzer is not active."
    )

# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\n  Regions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        total_checked += 1
        region_arn = f"arn:aws:access-analyzer:{region}:{account_id}:analyzer"

        try:
            client = session.client("accessanalyzer", region_name=region)
            analyzers = get_analyzers(client)

        except ClientError as e:
            code = e.response["Error"]["Code"]

            if code in ("AccessDenied", "AuthorizationError", "UnauthorizedAccess"):
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": region_arn, "Status": "SKIPPED",
                    "Evidence": (
                        f"Access denied when calling ListAnalyzers in region {region} "
                        f"({code}). Ensure the audit role has "
                        f"access-analyzer:ListAnalyzers permission."
                    ),
                })

            elif code == "UnsupportedOperationException":
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": region_arn, "Status": "SKIPPED",
                    "Evidence": (
                        f"IAM Access Analyzer is not supported in region {region}. "
                        f"This region may not offer the Access Analyzer service yet — skipped."
                    ),
                })

            else:
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": region_arn, "Status": "SKIPPED",
                    "Evidence": (
                        f"Unexpected API error in region {region} ({code}) — region skipped. "
                        f"Retry or check service availability."
                    ),
                })
            continue

        status, analyzer_arn, evidence = evaluate_analyzers(analyzers, region, account_id)

        if status == "COMPLIANT":
            compliant += 1
        else:
            non_compliant += 1

        results.append({
            "Account": account_id, "Region": region,
            "AnalyzerArn": analyzer_arn, "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"iam_access_analyzer_enabled_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "AnalyzerArn", "Status", "Evidence"]
        )
        writer.writeheader()
        writer.writerows(results)
    return filename

# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description="IAM Access Analyzer Enabled - Audit")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n====================================================")
    print("  CONTROL : IAM Access Analyzer Enabled in All Regions")
    print(f"  ACCOUNT : {account_id}")
    print("====================================================")

    results, total, compliant, non_compliant, skipped = check_control(session, account_id)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print("  SUMMARY")
    print("====================================================")
    print(f"  Control        : IAM Access Analyzer Enabled in All Regions")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Generated  : {csv_file}")
    print("====================================================\n")

if __name__ == "__main__":
    main()