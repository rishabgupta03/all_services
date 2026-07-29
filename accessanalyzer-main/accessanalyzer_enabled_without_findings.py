#!/usr/bin/env python3
"""
CONTROL : IAM Access Analyzer Is Active and Has No Active Findings
LOGIC   : For every opted-in region:
          PART 1 — At least one Analyzer must exist with status = ACTIVE
          PART 2 — That active Analyzer must have zero ACTIVE findings
          If no analyzer → NON_COMPLIANT (not enabled)
          If analyzer exists but not ACTIVE → NON_COMPLIANT (not running)
          If analyzer is ACTIVE but has findings → NON_COMPLIANT (unresolved access issues)
          If analyzer is ACTIVE and zero findings → COMPLIANT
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
            RoleSessionName="access-analyzer-findings-audit"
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

def list_analyzers(client):
    """Return all analyzers in a region via paginator."""
    analyzers = []
    paginator = client.get_paginator("list_analyzers")
    for page in paginator.paginate():
        analyzers.extend(page.get("analyzers", []))
    return analyzers


def list_active_findings(client, analyzer_arn):
    """
    Return all ACTIVE findings for a given analyzer via paginator.
    Filters server-side to only ACTIVE status — archived/resolved are excluded.
    """
    findings = []
    paginator = client.get_paginator("list_findings")
    for page in paginator.paginate(
        analyzerArn=analyzer_arn,
        filter={"status": {"eq": ["ACTIVE"]}}
    ):
        findings.extend(page.get("findings", []))
    return findings


def summarize_findings(findings) -> str:
    """
    Build a human-readable summary of active findings grouped by resource type.
    e.g. "S3 Bucket: 3, IAM Role: 1, KMS Key: 2"
    """
    type_counts = {}
    for f in findings:
        rtype = f.get("resourceType", "Unknown")
        type_counts[rtype] = type_counts.get(rtype, 0) + 1
    return ", ".join(f"{k}: {v}" for k, v in sorted(type_counts.items()))


def get_finding_detail(finding) -> str:
    """Extract key fields from a single finding for evidence."""
    fid        = finding.get("id", "unknown")
    resource   = finding.get("resource", "unknown")
    rtype      = finding.get("resourceType", "unknown")
    principal  = finding.get("principal", {})
    action     = finding.get("action", [])
    condition  = finding.get("condition", {})

    principal_str = ", ".join(
        f"{k}={v}" for k, v in principal.items()
    ) if principal else "N/A"

    action_str = ", ".join(action) if isinstance(action, list) else str(action)
    condition_str = str(condition) if condition else "None"

    return (
        f"FindingID={fid} | Resource={resource} | Type={rtype} | "
        f"Principal={principal_str} | Actions={action_str} | Condition={condition_str}"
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
        fallback_arn = f"arn:aws:access-analyzer:{region}:{account_id}:analyzer"

        # ── Step 1: Get client ────────────────────────────────────────────────
        try:
            client = session.client("accessanalyzer", region_name=region)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            skipped += 1
            results.append({
                "Account": account_id, "Region": region,
                "AnalyzerArn": fallback_arn, "AnalyzerStatus": "N/A",
                "ActiveFindings": "N/A", "Status": "SKIPPED",
                "Evidence": f"Failed to create Access Analyzer client in {region} ({code}).",
            })
            continue

        # ── Step 2: List analyzers ────────────────────────────────────────────
        try:
            analyzers = list_analyzers(client)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("AccessDenied", "AuthorizationError", "UnauthorizedAccess"):
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": fallback_arn, "AnalyzerStatus": "N/A",
                    "ActiveFindings": "N/A", "Status": "SKIPPED",
                    "Evidence": (
                        f"Access denied calling ListAnalyzers in {region} ({code}). "
                        f"Ensure audit role has access-analyzer:ListAnalyzers permission."
                    ),
                })
            elif code == "UnsupportedOperationException":
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": fallback_arn, "AnalyzerStatus": "N/A",
                    "ActiveFindings": "N/A", "Status": "SKIPPED",
                    "Evidence": (
                        f"IAM Access Analyzer is not supported in region {region}. "
                        f"This region may not offer the service yet — skipped."
                    ),
                })
            else:
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": fallback_arn, "AnalyzerStatus": "N/A",
                    "ActiveFindings": "N/A", "Status": "SKIPPED",
                    "Evidence": (
                        f"Unexpected API error listing analyzers in {region} ({code}) — skipped."
                    ),
                })
            continue

        # ── Step 3: PART 1 — Check analyzer existence and status ─────────────
        if not analyzers:
            non_compliant += 1
            results.append({
                "Account": account_id, "Region": region,
                "AnalyzerArn": "N/A", "AnalyzerStatus": "NOT CREATED",
                "ActiveFindings": "N/A", "Status": "NON_COMPLIANT",
                "Evidence": (
                    f"[NON_COMPLIANT] [NOT ENABLED] No IAM Access Analyzer exists in "
                    f"region {region}. The control requires at least one ACTIVE analyzer "
                    f"per region to continuously monitor for unintended external resource access. "
                    f"FIX: Go to IAM Access Analyzer console → select region {region} "
                    f"→ Create Analyzer (type: Account or Organization)."
                ),
            })
            continue

        # Find first ACTIVE analyzer
        active_analyzers = [a for a in analyzers if a.get("status") == "ACTIVE"]

        if not active_analyzers:
            # Analyzers exist but none are ACTIVE
            non_active_details = ", ".join(
                f"{a.get('name','?')} → {a.get('status','?')}" for a in analyzers
            )
            first_arn = analyzers[0].get("arn", fallback_arn)
            non_compliant += 1
            results.append({
                "Account": account_id, "Region": region,
                "AnalyzerArn": first_arn,
                "AnalyzerStatus": analyzers[0].get("status", "UNKNOWN"),
                "ActiveFindings": "N/A", "Status": "NON_COMPLIANT",
                "Evidence": (
                    f"[NON_COMPLIANT] [ANALYZER NOT ACTIVE] Analyzer(s) exist in region "
                    f"{region} but none are in ACTIVE state. "
                    f"Found: [{non_active_details}]. "
                    f"A non-active analyzer does not monitor resources or generate findings. "
                    f"FIX: Delete the failed/disabled analyzer and create a new ACTIVE one."
                ),
            })
            continue

        # Use the first active analyzer
        analyzer     = active_analyzers[0]
        analyzer_arn = analyzer.get("arn", fallback_arn)
        analyzer_name = analyzer.get("name", "unknown")
        analyzer_type = analyzer.get("type", "UNKNOWN")

        # ── Step 4: PART 2 — Check for active findings ───────────────────────
        try:
            findings = list_active_findings(client, analyzer_arn)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("AccessDenied", "AuthorizationError"):
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": analyzer_arn,
                    "AnalyzerStatus": "ACTIVE",
                    "ActiveFindings": "N/A", "Status": "SKIPPED",
                    "Evidence": (
                        f"Analyzer '{analyzer_name}' is ACTIVE in {region} but access was "
                        f"denied when listing findings ({code}). "
                        f"Ensure audit role has access-analyzer:ListFindings permission."
                    ),
                })
            else:
                skipped += 1
                results.append({
                    "Account": account_id, "Region": region,
                    "AnalyzerArn": analyzer_arn,
                    "AnalyzerStatus": "ACTIVE",
                    "ActiveFindings": "N/A", "Status": "SKIPPED",
                    "Evidence": (
                        f"Analyzer '{analyzer_name}' is ACTIVE in {region} but unexpected "
                        f"error listing findings ({code}) — skipped."
                    ),
                })
            continue

        finding_count = len(findings)

        # ── Step 5: Final verdict ─────────────────────────────────────────────
        if finding_count == 0:
            compliant += 1
            results.append({
                "Account": account_id, "Region": region,
                "AnalyzerArn": analyzer_arn,
                "AnalyzerStatus": "ACTIVE",
                "ActiveFindings": 0, "Status": "COMPLIANT",
                "Evidence": (
                    f"[COMPLIANT] Analyzer '{analyzer_name}' (type: {analyzer_type}) is ACTIVE "
                    f"in region {region} and has ZERO active findings. No unintended external "
                    f"or cross-account access has been detected on any resource in this region."
                ),
            })
        else:
            # Build per-finding detail for evidence (cap at 5 to keep CSV readable)
            type_summary  = summarize_findings(findings)
            finding_lines = [get_finding_detail(f) for f in findings[:5]]
            more_note     = (
                f" ... and {finding_count - 5} more findings not shown."
                if finding_count > 5 else ""
            )
            non_compliant += 1
            results.append({
                "Account": account_id, "Region": region,
                "AnalyzerArn": analyzer_arn,
                "AnalyzerStatus": "ACTIVE",
                "ActiveFindings": finding_count, "Status": "NON_COMPLIANT",
                "Evidence": (
                    f"[NON_COMPLIANT] [ACTIVE FINDINGS EXIST] Analyzer '{analyzer_name}' "
                    f"(type: {analyzer_type}) is ACTIVE in region {region} but has "
                    f"{finding_count} unresolved ACTIVE finding(s). "
                    f"Breakdown by resource type: [{type_summary}]. "
                    f"Findings (up to 5): {' || '.join(finding_lines)}{more_note} "
                    f"FIX: Review each finding in the IAM Access Analyzer console → "
                    f"either fix the resource policy to remove unintended access, "
                    f"or archive the finding if access is intentional and approved."
                ),
            })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"iam_access_analyzer_no_active_findings_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "AnalyzerArn", "AnalyzerStatus",
        "ActiveFindings", "Status", "Evidence"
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
        description="IAM Access Analyzer Active with No Active Findings - Audit"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n====================================================")
    print("  CONTROL : IAM Access Analyzer Active - No Active Findings")
    print(f"  ACCOUNT : {account_id}")
    print("====================================================")

    results, total, compliant, non_compliant, skipped = check_control(session, account_id)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print("  SUMMARY")
    print("====================================================")
    print(f"  Control        : IAM Access Analyzer Active - No Active Findings")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total}  (one per region)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Generated  : {csv_file}")
    print("====================================================\n")

if __name__ == "__main__":
    main()