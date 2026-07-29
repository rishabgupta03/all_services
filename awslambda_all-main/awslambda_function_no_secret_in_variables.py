#!/usr/bin/env python3
"""
Control : Lambda Function Environment Variables Do Not Contain Secrets
Checks every Lambda function's environment variables for (a) variable
names that suggest a secret is stored directly (password, api_key,
token, credential, etc.) and (b) values matching known hardcoded-secret
signatures (AWS keys, private keys, tokens, connection strings).

IMPORTANT: Evidence never includes the actual variable value - only the
variable name and which heuristic/pattern matched - so this report
cannot become a new source of leaked credentials.

Fix applied vs. previous version:
  A function with NO environment variables configured is now COMPLIANT,
  not SKIPPED. "No env vars" is a fully evaluable, conclusive answer to
  this control (there is nothing that could contain a secret) - it's
  not a case where the control couldn't be checked. The previous logic
  was marking every env-var-free function (often the majority of an
  account, especially ones that correctly use Secrets Manager / SSM
  instead of env vars) as SKIPPED, which is why skip counts were far
  higher than compliant+non-compliant combined.
"""

import argparse
import csv
import re
import boto3
from botocore.config import Config
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "Lambda Function Environment Variables Do Not Contain Secrets"

MAX_FINDINGS_PER_FUNCTION = 10

# Adaptive retries so transient throttling gets retried by the SDK
# instead of being recorded as a region-level skip.
BOTO_CONFIG = Config(retries={"max_attempts": 8, "mode": "adaptive"})

# Variable-name substrings that suggest a secret is stored directly
SENSITIVE_KEY_HINTS = (
    "password", "passwd", "pwd", "secret", "apikey", "api_key",
    "access_key", "accesskey", "private_key", "privatekey",
    "client_secret", "clientsecret", "credential", "auth_token",
    "authtoken", "token", "connection_string", "connectionstring",
    "encryption_key", "encryptionkey",
)

# Value patterns that look like real secrets, regardless of variable name
SECRET_VALUE_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    ("DB Connection String with Credentials", re.compile(r"(?i)(mongodb|postgres|mysql|redis)(\+srv)?://[^:\s]+:[^@\s]+@")),
]


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts", config=BOTO_CONFIG)
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts", config=BOTO_CONFIG).get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1", config=BOTO_CONFIG)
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
        "ThrottlingException": "Request throttled by AWS API (exhausted retries)",
        "Throttling": "Request throttled by AWS API (exhausted retries)",
        "InvalidClientTokenId": "Invalid credentials for this region/account",
    }.get(code, f"AWS error ({code})")
    return f"{context}: {friendly}" if context else friendly


def is_value_trivial(value):
    """Filters out obviously non-secret values (empty, boolean, plain numbers)."""
    if not value:
        return True
    if value.strip().lower() in ("true", "false", "none", "null"):
        return True
    if re.fullmatch(r"[0-9]+(\.[0-9]+)?", value.strip()):
        return True
    return False


def scan_env_vars(env_vars):
    """
    Scans a function's environment variables dict for secret indicators.
    Returns a list of findings (name + reason only, never the value).
    """
    findings = []
    for key, value in env_vars.items():
        if len(findings) >= MAX_FINDINGS_PER_FUNCTION:
            break
        key_lower = key.lower()
        if any(hint in key_lower for hint in SENSITIVE_KEY_HINTS) and not is_value_trivial(value):
            findings.append(f"Variable name '{key}' suggests a secret stored in plaintext")
            continue
        for label, pattern in SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                findings.append(f"Variable '{key}' value matches '{label}' pattern")
                break
    return findings


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            lambda_client = session.client("lambda", region_name=region, config=BOTO_CONFIG)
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
            env_vars = func.get("Environment", {}).get("Variables", {})

            if not env_vars:
                # No env vars at all is a conclusive COMPLIANT result, not a
                # skip - there is nothing present that could contain a secret.
                compliant += 1
                status = "COMPLIANT"
                evidence = "No environment variables configured - no secrets possible"
            else:
                findings = scan_env_vars(env_vars)
                if findings:
                    non_compliant += 1
                    status = "NON_COMPLIANT"
                    evidence = f"{len(findings)} potential secret(s) found: " + "; ".join(findings)
                else:
                    compliant += 1
                    status = "COMPLIANT"
                    evidence = f"No secret indicators detected across {len(env_vars)} variable(s)"

            results.append({
                "Region": region,
                "ResourceId": name,
                "ResourceArn": arn,
                "Status": status,
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"lambda_env_no_secrets_{account_id}.csv"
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
