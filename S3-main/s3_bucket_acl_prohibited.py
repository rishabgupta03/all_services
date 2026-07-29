#!/usr/bin/env python3
"""
Control : S3 bucket has bucket ACLs disabled

Logic   :
  For every S3 bucket, ObjectOwnership must be BucketOwnerEnforced.
  This is the only setting that completely disables ACLs.

  ObjectOwnership values:
    BucketOwnerEnforced  → ACLs DISABLED → COMPLIANT   ✅
    BucketOwnerPreferred → ACLs ENABLED  → NON_COMPLIANT ❌
    ObjectWriter         → ACLs ENABLED  → NON_COMPLIANT ❌

  OwnershipControlsNotFoundError (ownership controls never set):
    → ACLs are enabled (pre-April 2023 buckets default)
    → NON_COMPLIANT ❌

  Note: S3 is a global service — list_buckets returns ALL buckets.
  get_bucket_location is called per bucket to determine its region.
  get_bucket_ownership_controls is then called using a client that is
  built for THAT SPECIFIC REGION (see FIX note below).

  FIX (region-aware clients):
    Previously, a single client pinned to us-east-1 was used for every
    bucket call. That works for list_buckets (truly global) and usually
    works for get_bucket_location, but it breaks for "opt-in" regions
    (e.g. me-south-1, ap-southeast-3, eu-south-1, ap-southeast-4,
    il-central-1, af-south-1, ap-east-1, etc.) which do not support
    the automatic 301 redirect that older regions tolerate. Calling
    get_bucket_ownership_controls against such a bucket using the
    us-east-1 client raises IllegalLocationConstraintException, and the
    bucket gets marked SKIPPED instead of being evaluated.

    The fix is to build (and cache) one S3 client per region actually
    seen, and use the correctly-regioned client for every subsequent
    bucket-specific call.

  API flow:
    Step 1: list_buckets          → all bucket names (global, one call)
    Step 2: get_bucket_location   → bucket region for CSV
    Step 3: get_bucket_ownership_controls (using regional client)
                                   → ObjectOwnership value

  ARN format: arn:aws:s3:::{bucket_name} (no region/account in S3 ARNs)
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME        = "S3 bucket has bucket ACLs disabled"
COMPLIANT_OWNERSHIP = "BucketOwnerEnforced"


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
    Builds and caches one boto3 S3 client per region, so we never
    reuse a us-east-1 client against a bucket that actually lives in
    an opt-in region (which causes IllegalLocationConstraintException).
    """

    def __init__(self, session):
        self._session = session
        self._clients = {}

    def get(self, region):
        # Normalize: get_bucket_location returns None/"" for us-east-1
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
    """
    Returns the region of a bucket.
    get_bucket_location returns None for us-east-1 (maps to us-east-1).
    This call is made on the global (us-east-1) client, which AWS
    documents as safe/supported for get_bucket_location specifically.
    """
    try:
        resp   = global_s3_client.get_bucket_location(Bucket=bucket_name)
        region = resp.get("LocationConstraint") or "us-east-1"
        return region
    except ClientError:
        return "unknown"


def get_object_ownership(regional_s3_client, bucket_name):
    """
    Returns (object_ownership, error_code).
    object_ownership is the string value or None on error.
    error_code is None on success.

    IMPORTANT: regional_s3_client must be a client built for the
    bucket's own region, not a hardcoded us-east-1 client, otherwise
    opt-in regions raise IllegalLocationConstraintException.
    """
    try:
        resp  = regional_s3_client.get_bucket_ownership_controls(Bucket=bucket_name)
        rules = resp.get("OwnershipControls", {}).get("Rules", [])
        if rules:
            return rules[0].get("ObjectOwnership", "Unknown"), None
        return "Unknown", None
    except ClientError as e:
        code = e.response["Error"]["Code"]
        return None, code


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    client_cache = RegionalClientCache(session)

    # S3 is global — list_buckets returns all buckets
    try:
        global_s3_client = session.client("s3", region_name="us-east-1")
        buckets           = global_s3_client.list_buckets().get("Buckets", [])
    except ClientError as e:
        code = e.response["Error"]["Code"]
        results.append(_row(
            account_id, "global", "N/A",
            "N/A", "N/A", "SKIPPED",
            f"list_buckets failed: {code}",
        ))
        return results, 0, 0, 0, 1

    print(f"\nTotal buckets found: {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Scanning buckets"):
        bucket_name = bucket.get("Name", "N/A")
        bucket_arn  = f"arn:aws:s3:::{bucket_name}"

        # Get bucket region for CSV context + to pick the right client
        bucket_region = get_bucket_region(global_s3_client, bucket_name)

        # Build/reuse a client that matches the bucket's own region.
        # This is the fix: no more calling opt-in-region buckets from
        # a us-east-1 client, which used to raise
        # IllegalLocationConstraintException and get SKIPPED.
        regional_client = client_cache.get(bucket_region)

        # Get ObjectOwnership setting using the correctly-regioned client
        object_ownership, error_code = get_object_ownership(
            regional_client, bucket_name)

        # If the regional client still hits a location-constraint style
        # error (rare, e.g. mis-detected region), retry once against a
        # client built directly from the region reported in the error
        # message, before giving up.
        if error_code in ("IllegalLocationConstraintException", "AuthorizationHeaderMalformed"):
            retry_region = _extract_region_from_retry(regional_client, bucket_name)
            if retry_region:
                regional_client = client_cache.get(retry_region)
                object_ownership, error_code = get_object_ownership(
                    regional_client, bucket_name)
                bucket_region = retry_region

        # ── OwnershipControlsNotFoundError → never configured ──────────
        if error_code == "OwnershipControlsNotFoundError":
            non_compliant += 1
            total_checked += 1
            results.append(_row(
                account_id, bucket_region, bucket_name,
                bucket_arn, "NOT_CONFIGURED",
                "NON_COMPLIANT",
                f"Bucket '{bucket_name}' has no ownership controls "
                "configured (OwnershipControlsNotFoundError). "
                "ACLs are enabled by default. "
                "Set ObjectOwnership to BucketOwnerEnforced to "
                "disable ACLs and enforce bucket owner control.",
            ))
            continue

        # ── Access denied or other error ───────────────────────────────
        if error_code is not None:
            skipped += 1
            results.append(_row(
                account_id, bucket_region, bucket_name,
                bucket_arn, "N/A", "SKIPPED",
                f"get_bucket_ownership_controls failed: {error_code}.",
            ))
            continue

        total_checked += 1

        if object_ownership == COMPLIANT_OWNERSHIP:
            compliant += 1
            status   = "COMPLIANT"
            evidence = (
                f"ObjectOwnership=BucketOwnerEnforced for bucket "
                f"'{bucket_name}' (region: {bucket_region}). "
                "ACLs are completely disabled. The bucket owner "
                "automatically owns and has full control over every "
                "object. Access is controlled through bucket policies only."
            )
        elif object_ownership in ("BucketOwnerPreferred", "ObjectWriter"):
            non_compliant += 1
            status   = "NON_COMPLIANT"
            if object_ownership == "BucketOwnerPreferred":
                detail = (
                    "ACLs are enabled. Ownership changes to bucket owner "
                    "only when objects are uploaded with the "
                    "bucket-owner-full-control ACL — other uploads "
                    "retain uploader ownership."
                )
            else:
                detail = (
                    "ACLs are enabled. The uploading account retains "
                    "object ownership — cross-account uploads can result "
                    "in objects the bucket owner cannot control."
                )
            evidence = (
                f"ObjectOwnership={object_ownership} for bucket "
                f"'{bucket_name}' (region: {bucket_region}). "
                f"{detail} "
                "Set ObjectOwnership to BucketOwnerEnforced to "
                "disable ACLs."
            )
        else:
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"ObjectOwnership='{object_ownership}' is an unrecognised "
                f"value for bucket '{bucket_name}' "
                f"(region: {bucket_region}). "
                "Expected BucketOwnerEnforced. Manual review required."
            )

        results.append(_row(
            account_id, bucket_region, bucket_name,
            bucket_arn, object_ownership,
            status, evidence,
        ))

    return results, total_checked, compliant, non_compliant, skipped


def _extract_region_from_retry(client, bucket_name):
    """
    Best-effort fallback: try HeadBucket, which returns the bucket's
    real region in the 'x-amz-bucket-region' response header even on
    failure, via the error response metadata. Returns None if it
    can't be determined.
    """
    try:
        client.head_bucket(Bucket=bucket_name)
    except ClientError as e:
        region = e.response.get("ResponseMetadata", {}) \
                            .get("HTTPHeaders", {}) \
                            .get("x-amz-bucket-region")
        return region
    return None


def _row(account, region, bucket_name, bucket_arn,
         object_ownership, status, evidence):
    return {
        "Account":          account,
        "Region":           region,
        "BucketName":       bucket_name,
        "ResourceArn":      bucket_arn,
        "ObjectOwnership":  object_ownership,
        "Status":           status,
        "Evidence":         evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"s3_bucket_acls_disabled_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "BucketName", "ResourceArn",
        "ObjectOwnership", "Status", "Evidence",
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
        description="Check: S3 bucket has bucket ACLs disabled"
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
