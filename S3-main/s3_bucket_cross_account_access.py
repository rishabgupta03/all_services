#!/usr/bin/env python3
"""
Control : S3 bucket policy does not allow cross-account access

Logic   :
  For every S3 bucket that has a bucket policy, parse each policy
  statement and detect if any ALLOW statement grants access to
  principals from a DIFFERENT AWS account.

  Cross-account is identified when Principal contains:
    1. "*" (wildcard) — allows everyone including other accounts
    2. An AWS account ID different from the bucket's own account
    3. An IAM ARN (user/role/root) from a different account ID

  NOT cross-account (COMPLIANT):
    - No bucket policy exists (no grant = no cross-account grant)
    - Only same-account principals in Allow statements
    - AWS service principals (e.g. "s3.amazonaws.com", "lambda.amazonaws.com")
    - Federated principals (saml-provider, cognito-identity, web-identity)
    - Effect=Deny statements (deny does not grant access)

  COMPLIANT     → No bucket policy OR no cross-account Allow principals
  NON_COMPLIANT → Any Allow statement grants access to external account
                  or wildcard "*"
  SKIPPED       → Access denied reading bucket policy

  FIX (region-aware clients):
    get_bucket_policy (like get_bucket_ownership_controls) is a
    bucket-specific call, not a truly global one. Calling it from a
    client hardcoded to us-east-1 against a bucket in an "opt-in"
    region (e.g. me-south-1, ap-southeast-3, eu-south-1,
    ap-southeast-4, il-central-1, af-south-1, ap-east-1, etc.) raises
    IllegalLocationConstraintException, because those regions don't
    support the automatic redirect older regions tolerate. This
    version builds/caches one S3 client per region actually seen (via
    get_bucket_location) and uses that correctly-regioned client for
    get_bucket_policy, so those buckets no longer get SKIPPED.

  API flow (S3 is global for list_buckets only):
    Step 1: list_buckets              → all buckets (one call)
    Step 2: get_bucket_location       → bucket region for CSV
    Step 3: get_bucket_policy (regional client) → policy JSON string
            NoSuchBucketPolicy → COMPLIANT (no policy)
    Step 4: Parse policy JSON → check each statement principal

  ARN: arn:aws:s3:::{bucket_name}
"""

import argparse
import csv
import json
import re
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "S3 bucket policy does not allow cross-account access"

# Regex to extract 12-digit AWS account ID from ARN or standalone
ACCOUNT_ID_RE = re.compile(r"\d{12}")

# AWS service principal suffixes — not cross-account
SERVICE_PRINCIPAL_SUFFIXES = (
    ".amazonaws.com",
    ".amazon.com",
)


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        creds = base.client("sts").assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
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
# REGIONAL CLIENT CACHE
# ==================================================
class RegionalClientCache:
    """
    Builds and caches one boto3 S3 client per region, so bucket-specific
    calls (like get_bucket_policy) always go to a client matching the
    bucket's own region instead of a hardcoded us-east-1 client. This
    avoids IllegalLocationConstraintException on opt-in regions.
    """

    def __init__(self, session):
        self._session = session
        self._clients = {}

    def get(self, region):
        normalized = region if region and region != "unknown" else "us-east-1"
        if normalized not in self._clients:
            self._clients[normalized] = self._session.client(
                "s3", region_name=normalized
            )
        return self._clients[normalized]


# ==================================================
# HELPERS
# ==================================================
def get_bucket_region(global_s3_client, bucket_name):
    """Returns bucket region (None → us-east-1 AWS quirk)."""
    try:
        resp = global_s3_client.get_bucket_location(Bucket=bucket_name)
        return resp.get("LocationConstraint") or "us-east-1"
    except ClientError:
        return "unknown"


def extract_region_via_head_bucket(client, bucket_name):
    """
    Fallback: HeadBucket returns the bucket's real region in the
    'x-amz-bucket-region' header even on failure. Used as a retry path
    if a regional call still hits a location-constraint style error.
    Returns None if it can't be determined.
    """
    try:
        client.head_bucket(Bucket=bucket_name)
    except ClientError as e:
        return e.response.get("ResponseMetadata", {}) \
                          .get("HTTPHeaders", {}) \
                          .get("x-amz-bucket-region")
    return None


def normalize_principals(principal):
    """
    Normalize Principal field to a flat list of strings.
    Principal can be:
      "*"                     → ["*"]
      "arn:aws:..."           → ["arn:aws:..."]
      {"AWS": "arn:..."}      → ["arn:..."]
      {"AWS": [...]}          → [...]
      {"Service": "..."}      → ["service:..."]
      {"Federated": "..."}    → ["federated:..."]
      combinations of above   → flat list
    """
    if isinstance(principal, str):
        return [principal]

    principals = []
    if isinstance(principal, dict):
        for key, val in principal.items():
            if isinstance(val, list):
                for v in val:
                    principals.append(f"{key}:{v}" if key != "AWS" else v)
            else:
                principals.append(f"{key}:{val}" if key != "AWS" else val)
    return principals


def is_cross_account_principal(principal_str, own_account_id):
    """
    Returns True if this principal grants access to a different account.

    Rules:
      "*"                          → True  (everyone = cross-account)
      AWS service principal        → False (not cross-account)
      Federated principal          → False (not cross-account per this control)
      Same-account ARN/ID          → False
      Different-account ARN/ID     → True
    """
    p = principal_str.strip()

    # Wildcard — everyone including other accounts
    if p == "*":
        return True

    # AWS service principals (e.g. s3.amazonaws.com)
    if any(p.endswith(sfx) for sfx in SERVICE_PRINCIPAL_SUFFIXES):
        return False
    if p.startswith("Service:"):
        return False

    # Federated principals (SAML, Cognito, web-identity)
    if p.startswith("Federated:"):
        return False

    # Strip "AWS:" prefix if normalizer left it
    clean = p.replace("AWS:", "").strip()

    # Extract all account IDs from the principal string
    account_ids = ACCOUNT_ID_RE.findall(clean)
    if not account_ids:
        # No account ID found — unknown format, flag conservatively
        return True

    # If ANY account ID in the principal is different → cross-account
    for acc_id in account_ids:
        if acc_id != own_account_id:
            return True
    return False


def analyze_policy(policy_json, own_account_id):
    """
    Parse the bucket policy JSON and return:
    (cross_account_found, cross_account_details)

    Only checks Effect=Allow statements.
    Effect=Deny statements are skipped — deny doesn't grant access.
    """
    try:
        policy         = json.loads(policy_json)
    except json.JSONDecodeError:
        return False, ["Failed to parse policy JSON"]

    statements     = policy.get("Statement", [])
    cross_findings = []

    for stmt in statements:
        effect    = stmt.get("Effect", "Allow")
        # Skip Deny statements — deny does not grant access
        if effect.upper() == "DENY":
            continue

        principal  = stmt.get("Principal")
        if principal is None:
            continue

        sid        = stmt.get("Sid", "no-sid")
        actions    = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        principals = normalize_principals(principal)
        for p in principals:
            if is_cross_account_principal(p, own_account_id):
                cross_findings.append(
                    f"Sid='{sid}' allows principal '{p}' "
                    f"(actions: {', '.join(actions[:3])}"
                    f"{'...' if len(actions) > 3 else ''})"
                )

    return len(cross_findings) > 0, cross_findings


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    client_cache = RegionalClientCache(session)

    try:
        global_s3_client = session.client("s3", region_name="us-east-1")
        buckets           = global_s3_client.list_buckets().get("Buckets", [])
    except ClientError as e:
        code = e.response["Error"]["Code"]
        results.append(_row(
            account_id, "global", "N/A", "N/A",
            "N/A", "SKIPPED",
            f"list_buckets failed: {code}",
        ))
        return results, 0, 0, 0, 1

    print(f"\nTotal buckets found: {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Scanning buckets"):
        bucket_name   = bucket.get("Name", "N/A")
        bucket_arn    = f"arn:aws:s3:::{bucket_name}"
        bucket_region = get_bucket_region(global_s3_client, bucket_name)

        # Build/reuse a client that matches the bucket's own region.
        # This is the fix: avoids IllegalLocationConstraintException
        # for buckets in opt-in regions.
        regional_client = client_cache.get(bucket_region)

        # ── Get bucket policy (using regional client) ──────────────────
        policy_json, error_code = _get_bucket_policy(
            regional_client, bucket_name)

        # If we still hit a location-constraint style error, retry once
        # using the region reported directly by HeadBucket.
        if error_code in ("IllegalLocationConstraintException",
                           "AuthorizationHeaderMalformed"):
            retry_region = extract_region_via_head_bucket(
                regional_client, bucket_name)
            if retry_region:
                regional_client = client_cache.get(retry_region)
                policy_json, error_code = _get_bucket_policy(
                    regional_client, bucket_name)
                bucket_region = retry_region

        if error_code == "NoSuchBucketPolicy":
            # No policy = no cross-account grant = COMPLIANT
            compliant += 1
            total_checked += 1
            results.append(_row(
                account_id, bucket_region, bucket_name, bucket_arn,
                "NO_POLICY", "COMPLIANT",
                f"Bucket '{bucket_name}' has no bucket policy. "
                "Without a policy, cross-account access cannot be "
                "granted via bucket policy.",
            ))
            continue
        elif error_code is not None:
            skipped += 1
            if error_code in ("AccessDenied", "AccessDeniedException"):
                note = f"Access denied reading bucket policy: {error_code}."
            else:
                note = f"get_bucket_policy failed: {error_code}."
            results.append(_row(
                account_id, bucket_region, bucket_name, bucket_arn,
                "N/A", "SKIPPED", note,
            ))
            continue

        # ── Analyze policy for cross-account principals ────────────────
        cross_found, cross_details = analyze_policy(
            policy_json, account_id)

        total_checked += 1

        if not cross_found:
            compliant += 1
            status   = "COMPLIANT"
            evidence = (
                f"Bucket policy for '{bucket_name}' "
                f"(region: {bucket_region}) does not grant access to "
                "any external AWS account or wildcard principal in "
                "Allow statements."
            )
        else:
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"Bucket policy for '{bucket_name}' "
                f"(region: {bucket_region}) allows cross-account access "
                f"in {len(cross_details)} statement(s): "
                + "; ".join(cross_details)
                + ". Remove or restrict these principals to same-account "
                "entities only."
            )

        results.append(_row(
            account_id, bucket_region, bucket_name, bucket_arn,
            "HAS_POLICY", status, evidence,
        ))

    return results, total_checked, compliant, non_compliant, skipped


def _get_bucket_policy(regional_s3_client, bucket_name):
    """
    Returns (policy_json_string_or_None, error_code_or_None).
    """
    try:
        resp = regional_s3_client.get_bucket_policy(Bucket=bucket_name)
        return resp.get("Policy", "{}"), None
    except ClientError as e:
        return None, e.response["Error"]["Code"]


def _row(account, region, bucket_name, bucket_arn,
         policy_status, status, evidence):
    return {
        "Account":       account,
        "Region":        region,
        "BucketName":    bucket_name,
        "ResourceArn":   bucket_arn,
        "PolicyStatus":  policy_status,
        "Status":        status,
        "Evidence":      evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"s3_bucket_policy_no_cross_account_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "Region", "BucketName", "ResourceArn",
        "PolicyStatus", "Status", "Evidence",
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
        description=(
            "Check: S3 bucket policy does not allow "
            "cross-account access"
        )
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    filename = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"  CONTROL        : {CONTROL_NAME}")
    print(f"  ACCOUNT        : {account_id}")
    print(f"  TOTAL CHECKED  : {total_checked}")
    print(f"  COMPLIANT      : {compliant}")
    print(f"  NON-COMPLIANT  : {non_compliant}")
    print(f"  SKIPPED        : {skipped}")
    print(f"  OVERALL STATUS : {overall}")
    print(f"  CSV GENERATED  : {filename}")
    print("=" * 60)

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()
