#!/usr/bin/env python3
"""
Control: SSM document contains no secrets.

Checks every customer-owned (Self-owned) SSM document in every enabled
region. Retrieves the document's content and scans it against a set of
heuristic patterns for hardcoded secrets: AWS access keys, private key
blocks, and generic password/token/API-key assignments.

Note: this is a heuristic, pattern-based scan (similar in spirit to tools
like detect-secrets or truffleHog), not a guarantee of detection. It will
not flag secure patterns like SSM parameter placeholders
("{{ MyParameter }}") or Secrets Manager/Parameter Store dynamic references
("{{resolve:secretsmanager:...}}", "{{ssm-secure:...}}"), since those are
references to secrets, not the secrets themselves - which is the
recommended pattern for SSM documents.

Matched values are redacted in the evidence output; only the pattern type
and a short redacted snippet are recorded, to avoid writing real secret
material into the CSV report.
"""

import boto3
import argparse
import csv
import re
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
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
def error_evidence(e):
    """Classify a ClientError into a short code + human-readable evidence string."""
    code = e.response.get("Error", {}).get("Code", "UnknownError")
    msg = e.response.get("Error", {}).get("Message", str(e))
    return code, f"{code}: {msg}"[:200]


# Patterns that indicate a secret was likely referenced securely rather than
# hardcoded - skip any line containing these before applying secret patterns.
SAFE_REFERENCE_PATTERNS = [
    re.compile(r"\{\{\s*resolve:secretsmanager:", re.IGNORECASE),
    re.compile(r"\{\{\s*resolve:ssm-secure:", re.IGNORECASE),
    re.compile(r"\{\{\s*ssm-secure:", re.IGNORECASE),
]

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    (
        "Hardcoded Password/Secret/Token Assignment",
        re.compile(
            r'(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\b'
            r'\s*[:=]\s*["\']?([A-Za-z0-9/+=_\-]{8,})["\']?'
        )
    ),
]


def redact(value, keep=4):
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def scan_content_for_secrets(content):
    """Returns a list of redacted finding descriptions."""
    findings = []

    for line in content.splitlines():
        if any(p.search(line) for p in SAFE_REFERENCE_PATTERNS):
            continue

        for pattern_name, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                matched_text = match.group(0)
                findings.append(f"{pattern_name} (redacted: {redact(matched_text)})")

    return findings


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            ssm = session.client("ssm", region_name=region)
            paginator = ssm.get_paginator("list_documents")
            documents = []
            for page in paginator.paginate(
                Filters=[{"Key": "Owner", "Values": ["Self"]}]
            ):
                documents.extend(page.get("DocumentIdentifiers", []))
        except ClientError as e:
            code, evidence = error_evidence(e)
            skipped += 1
            results.append({
                "Region": region,
                "DocumentName": "N/A",
                "DocumentArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": evidence
            })
            continue

        for doc in documents:
            total_checked += 1
            doc_name = doc.get("Name", "N/A")
            doc_arn = f"arn:aws:ssm:{region}:{account_id}:document/{doc_name}"

            try:
                content = ssm.get_document(Name=doc_name).get("Content", "")
            except ClientError as e:
                code, evidence = error_evidence(e)
                skipped += 1
                total_checked -= 1
                results.append({
                    "Region": region,
                    "DocumentName": doc_name,
                    "DocumentArn": doc_arn,
                    "Status": "SKIPPED",
                    "Evidence": evidence
                })
                continue

            findings = scan_content_for_secrets(content)

            if not findings:
                status = "COMPLIANT"
                compliant += 1
                evidence = "No hardcoded secret patterns detected in document content"
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1
                evidence = "; ".join(findings)

            results.append({
                "Region": region,
                "DocumentName": doc_name,
                "DocumentArn": doc_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    filename = f"ssm_document_no_secrets_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "DocumentName", "DocumentArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "DocumentName": row["DocumentName"],
                "DocumentArn": row["DocumentArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(
        description="Check SSM documents do not contain hardcoded secrets."
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    control_name = "SSM - Document Contains No Secrets"

    results, total_checked, compliant, non_compliant, skipped = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()