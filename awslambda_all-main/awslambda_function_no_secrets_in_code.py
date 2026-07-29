#!/usr/bin/env python3
"""
Control : Lambda Function Code Contains No Hardcoded Secrets
Downloads each Zip-packaged Lambda function's deployment package and scans
its text files for common hardcoded-secret signatures (API keys, private
keys, tokens, connection strings). Container-image functions are out of
scope (code lives in ECR, not a downloadable package) and are skipped.

IMPORTANT: Evidence never includes the matched secret text itself - only
the pattern name, file, and line number - so this report cannot become a
new source of leaked credentials.
"""

import argparse
import csv
import io
import re
import zipfile
import urllib.request
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function Code Contains No Hardcoded Secrets"

# Scan limits - keep runtime and evidence size bounded
MAX_PACKAGE_SIZE_BYTES = 50 * 1024 * 1024   # skip packages larger than this
MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024       # skip individual files larger than this
MAX_FILES_PER_FUNCTION = 500                # cap files scanned per function
MAX_FINDINGS_PER_FUNCTION = 10              # cap findings reported per function

SKIP_DIR_PREFIXES = ("node_modules/", "vendor/", ".git/", "__pycache__/", "dist/", "site-packages/")
SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".whl", ".so",
    ".pyc", ".jar", ".class", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".exe", ".dll",
)

# Common hardcoded-secret signatures (same category used by gitleaks/truffleHog style scanners)
SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS Secret Access Key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\'\"][A-Za-z0-9/+=]{40}[\'\"]")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("DB Connection String with Credentials", re.compile(r"(?i)(mongodb|postgres|mysql|redis)(\+srv)?://[^:\s\'\"]+:[^@\s\'\"]+@")),
    ("Generic Hardcoded Secret Assignment", re.compile(r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[=:]\s*[\'\"][A-Za-z0-9\-_/+=]{8,}[\'\"]")),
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
def classify_error(e, context=""):
    """
    Turns a ClientError into a short, human-readable evidence string.
    One place to maintain error meaning -> no repeated try/except sprawl.
    """
    code = e.response.get("Error", {}).get("Code", "Unknown")
    friendly = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AccessDeniedException": "Access denied - insufficient permissions",
        "UnauthorizedOperation": "Not authorized to perform this operation",
        "ResourceNotFoundException": "Resource not found (may have been deleted)",
        "ThrottlingException": "Request throttled by AWS API",
        "Throttling": "Request throttled by AWS API",
        "InvalidClientTokenId": "Invalid credentials for this region/account",
    }.get(code, f"AWS error ({code})")
    return f"{context}: {friendly}" if context else friendly


def scan_package_for_secrets(zip_bytes):
    """
    Scans a Lambda deployment package (zip bytes) for hardcoded-secret
    patterns. Returns (findings, files_scanned) or (None, 0) if the
    archive itself could not be read.
    Findings never contain the matched secret text - only pattern/file/line.
    """
    findings = []
    files_scanned = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                if files_scanned >= MAX_FILES_PER_FUNCTION or len(findings) >= MAX_FINDINGS_PER_FUNCTION:
                    break
                fname = info.filename
                if info.is_dir() or info.file_size > MAX_FILE_SIZE_BYTES:
                    continue
                if any(part in fname for part in SKIP_DIR_PREFIXES) or fname.lower().endswith(SKIP_EXTENSIONS):
                    continue
                try:
                    text = zf.read(fname).decode("utf-8")
                except (UnicodeDecodeError, zipfile.BadZipFile):
                    continue  # binary or unreadable - not a text source file
                files_scanned += 1
                for label, pattern in SECRET_PATTERNS:
                    match = pattern.search(text)
                    if match:
                        line_no = text.count("\n", 0, match.start()) + 1
                        findings.append(f"{label} in {fname}:L{line_no}")
                        if len(findings) >= MAX_FINDINGS_PER_FUNCTION:
                            break
    except zipfile.BadZipFile:
        return None, 0
    return findings, files_scanned


def download_package(url):
    """Downloads a presigned S3 deployment package URL. Returns (bytes, error)."""
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return resp.read(), None
    except Exception as e:
        return None, f"Failed to download function code package: {e}"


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
            lambda_client = session.client("lambda", region_name=region)
            paginator = lambda_client.get_paginator("list_functions")
            functions = []
            for page in paginator.paginate():
                functions.extend(page.get("Functions", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e, "Region-level failure"),
            })
            continue

        for func in tqdm(functions, desc=f"  {region} functions", leave=False):
            total_checked += 1
            name = func.get("FunctionName", "N/A")
            arn = func.get("FunctionArn", "N/A")
            package_type = func.get("PackageType", "Zip")
            code_size = func.get("CodeSize", 0)

            if package_type != "Zip":
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": "Container image-based function - code scanning not supported",
                })
                continue

            if code_size > MAX_PACKAGE_SIZE_BYTES:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Package size ({code_size} bytes) exceeds scan limit - skipped for performance",
                })
                continue

            try:
                code_url = lambda_client.get_function(FunctionName=name)["Code"].get("Location")
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e, "Unable to fetch function code"),
                })
                continue

            package_bytes, dl_error = download_package(code_url)
            if dl_error:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED", "Evidence": dl_error,
                })
                continue

            findings, files_scanned = scan_package_for_secrets(package_bytes)
            if findings is None:
                skipped += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "SKIPPED",
                    "Evidence": "Function code package could not be read (corrupt or unsupported archive)",
                })
            elif findings:
                non_compliant += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": f"{len(findings)} potential secret(s) found: " + "; ".join(findings),
                })
            else:
                compliant += 1
                results.append({
                    "Region": region, "ResourceId": name, "ResourceArn": arn,
                    "Status": "COMPLIANT",
                    "Evidence": f"No hardcoded secret patterns detected ({files_scanned} file(s) scanned)",
                })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"lambda_no_hardcoded_secrets_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"],
            })
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 70)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 70)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    filename = write_csv(account_id, results)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)
    print(f"Control        : {CONTROL_NAME}")
    print(f"Account        : {account_id}")
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {filename}")
    print("=" * 70)


if __name__ == "__main__":
    main()