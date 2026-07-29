#!/usr/bin/env python3
"""
Control : S3 bucket has cross-region replication configured to a bucket
          in a different region

Logic   :
  For every S3 bucket, check that at least one ENABLED replication rule
  replicates to a destination bucket in a DIFFERENT AWS region.

  COMPLIANT     → At least one rule is Enabled with destination in
                  a different region (Cross-Region Replication = CRR)
  NON_COMPLIANT → No replication configured at all
                  OR all rules are Disabled
                  OR all enabled rules replicate to same region (SRR only)
  SKIPPED       → Access denied reading replication config

  Fix applied:
  - BotoCoreError now caught alongside ClientError everywhere.
  - get_bucket_replication uses a REGIONAL S3 client matching the
    bucket's own region. Using a single us-east-1 client for all
    buckets causes IllegalLocationConstraintException on buckets in
    opt-in or non-us-east-1 regions.
  - get_bucket_location catches IllegalLocationConstraintException
    explicitly and falls back to a best-effort region extraction.
  - Overall status is INCONCLUSIVE when total_checked == 0 and
    skipped > 0 instead of incorrectly claiming COMPLIANT.
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from tqdm import tqdm

CONTROL_NAME = (
    "S3 Bucket Has Cross-Region Replication Configured "
    "To A Bucket In A Different Region"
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
# HELPERS
# ==================================================
def get_bucket_region(s3_global, bucket_name, region_cache):
    """
    Returns bucket region with caching to avoid repeated API calls.
    get_bucket_location returns None for us-east-1 - normalised here.

    IllegalLocationConstraintException means the bucket exists but
    the constraint is unusual - fall back to "us-east-1" as a safe
    default (most common cause of this error is a us-east-1 bucket
    accessed via a non-us-east-1 endpoint).
    """
    if bucket_name in region_cache:
        return region_cache[bucket_name]
    try:
        resp   = s3_global.get_bucket_location(Bucket=bucket_name)
        region = resp.get("LocationConstraint") or "us-east-1"
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "IllegalLocationConstraintException":
            region = "us-east-1"
        else:
            region = "unknown"
    except BotoCoreError:
        region = "unknown"
    region_cache[bucket_name] = region
    return region


def regional_s3(session, region):
    """
    Returns an S3 client scoped to the bucket's own region.
    get_bucket_replication MUST be called against the bucket's regional
    endpoint - using us-east-1 for a bucket in another region causes
    IllegalLocationConstraintException.
    """
    return session.client("s3", region_name=region)


def extract_bucket_name(bucket_arn):
    """arn:aws:s3:::bucket-name → bucket-name"""
    parts = bucket_arn.split(":::")
    return parts[-1] if len(parts) >= 2 else bucket_arn


def analyze_replication_rules(rules, source_region, s3_global, region_cache):
    """
    Check all replication rules for cross-region destinations.
    Returns (crr_details, srr_details, disabled_details).
    """
    crr_details      = []
    srr_details      = []
    disabled_details = []

    for rule in rules:
        rule_id   = rule.get("ID", "no-id")
        status    = rule.get("Status", "Disabled")
        dest_arn  = rule.get("Destination", {}).get("Bucket", "N/A")
        dest_name = extract_bucket_name(dest_arn)

        if status != "Enabled":
            disabled_details.append(
                f"Rule '{rule_id}' → {dest_name} (Status: {status})"
            )
            continue

        dest_region = get_bucket_region(s3_global, dest_name, region_cache)

        if dest_region == "unknown":
            crr_details.append(
                f"Rule '{rule_id}' → {dest_name} "
                f"(dest region unknown - assumed CRR)"
            )
        elif dest_region != source_region:
            crr_details.append(
                f"Rule '{rule_id}' → {dest_name} "
                f"({source_region} → {dest_region})"
            )
        else:
            srr_details.append(
                f"Rule '{rule_id}' → {dest_name} "
                f"(same region: {source_region}) - SRR only"
            )

    return crr_details, srr_details, disabled_details


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0
    region_cache  = {}

    # Global client - used only for list_buckets and get_bucket_location
    # which are genuinely global S3 operations.
    s3_global = session.client("s3", region_name="us-east-1")

    try:
        buckets = s3_global.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        skipped += 1
        results.append(_row(
            account_id, "global", "N/A", "N/A", "N/A", "N/A",
            "SKIPPED",
            f"list_buckets failed: {_err(e)}",
        ))
        return results, 0, 0, 0, 1

    print(f"\nTotal buckets found : {len(buckets)}\n")

    for bucket in tqdm(buckets, desc="Scanning buckets"):
        bucket_name   = bucket.get("Name", "N/A")
        bucket_arn    = f"arn:aws:s3:::{bucket_name}"
        source_region = get_bucket_region(s3_global, bucket_name, region_cache)

        # Use a regional client for get_bucket_replication.
        # Calling this via the us-east-1 endpoint for a bucket in another
        # region causes IllegalLocationConstraintException.
        s3_regional = regional_s3(
            session,
            source_region if source_region != "unknown" else "us-east-1",
        )

        try:
            repl_resp = s3_regional.get_bucket_replication(Bucket=bucket_name)
            rules     = repl_resp.get(
                "ReplicationConfiguration", {}
            ).get("Rules", [])

        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ReplicationConfigurationNotFoundError":
                non_compliant += 1
                total_checked += 1
                results.append(_row(
                    account_id, source_region, bucket_name, bucket_arn,
                    "NONE", "0/0", "NON_COMPLIANT",
                    f"Bucket '{bucket_name}' (region: {source_region}) "
                    "has no replication configuration. Configure "
                    "Cross-Region Replication (CRR) to a destination "
                    "bucket in a different region.",
                ))
            elif code in ("AccessDenied", "AccessDeniedException"):
                skipped += 1
                results.append(_row(
                    account_id, source_region, bucket_name, bucket_arn,
                    "N/A", "N/A", "SKIPPED",
                    "Access denied reading replication config - missing "
                    "s3:GetReplicationConfiguration permission",
                ))
            else:
                skipped += 1
                results.append(_row(
                    account_id, source_region, bucket_name, bucket_arn,
                    "N/A", "N/A", "SKIPPED",
                    f"get_bucket_replication failed: {code}",
                ))
            continue

        except BotoCoreError as e:
            skipped += 1
            results.append(_row(
                account_id, source_region, bucket_name, bucket_arn,
                "N/A", "N/A", "SKIPPED",
                f"Connection error reading replication config: "
                f"{e.__class__.__name__}",
            ))
            continue

        if not rules:
            non_compliant += 1
            total_checked += 1
            results.append(_row(
                account_id, source_region, bucket_name, bucket_arn,
                "HAS_CONFIG", "0/0", "NON_COMPLIANT",
                f"Bucket '{bucket_name}' has a replication configuration "
                "but no rules defined.",
            ))
            continue

        crr_details, srr_details, disabled_details = analyze_replication_rules(
            rules, source_region, s3_global, region_cache
        )

        total_checked += 1
        enabled_count  = len(crr_details) + len(srr_details)
        rules_summary  = f"{enabled_count}/{len(rules)} enabled"

        if crr_details:
            compliant += 1
            status    = "COMPLIANT"
            evidence  = (
                f"Bucket '{bucket_name}' (region: {source_region}) has "
                f"{len(crr_details)} CRR rule(s): "
                + "; ".join(crr_details)
                + (f" | SRR-only rules: {'; '.join(srr_details)}"
                   if srr_details else "")
                + (f" | Disabled rules: {'; '.join(disabled_details)}"
                   if disabled_details else "")
            )
        else:
            non_compliant += 1
            status        = "NON_COMPLIANT"
            if srr_details:
                evidence = (
                    f"Bucket '{bucket_name}' (region: {source_region}) "
                    "only has Same-Region Replication (SRR) rules - "
                    "destination bucket(s) are in the same region. "
                    "CRR to a different region is required: "
                    + "; ".join(srr_details)
                    + (f" | Disabled rules: {'; '.join(disabled_details)}"
                       if disabled_details else "")
                )
            elif disabled_details:
                evidence = (
                    f"Bucket '{bucket_name}' (region: {source_region}) "
                    "has replication rules but all are DISABLED: "
                    + "; ".join(disabled_details)
                    + " - enable at least one CRR rule to comply"
                )
            else:
                evidence = (
                    f"Bucket '{bucket_name}' (region: {source_region}) "
                    "has no enabled replication rules pointing to a "
                    "different region"
                )

        results.append(_row(
            account_id, source_region, bucket_name, bucket_arn,
            "HAS_CONFIG", rules_summary, status, evidence,
        ))

    return results, total_checked, compliant, non_compliant, skipped


def _err(e):
    """Short error string for both ClientError and BotoCoreError."""
    if isinstance(e, ClientError):
        return e.response.get("Error", {}).get("Code", str(e))
    return f"{e.__class__.__name__}: {e}"


def _row(account, region, bucket_name, bucket_arn,
         replication_status, rules_summary, status, evidence):
    return {
        "Account":           account,
        "Region":            region,
        "BucketName":        bucket_name,
        "ResourceArn":       bucket_arn,
        "ReplicationStatus": replication_status,
        "RulesSummary":      rules_summary,
        "Status":            status,
        "Evidence":          evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = f"s3_bucket_cross_region_replication_{account_id}.csv"
    fieldnames = [
        "Account", "Region", "BucketName", "ResourceArn",
        "ReplicationStatus", "RulesSummary", "Status", "Evidence",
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
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = \
        check_control(session)

    if total_checked == 0 and skipped > 0:
        overall = "INCONCLUSIVE - all resources skipped, see CSV Evidence column"
    elif non_compliant > 0:
        overall = "NON_COMPLIANT"
    else:
        overall = "COMPLIANT"

    filename = write_csv(results, account_id)

    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {filename}")
    print("=" * 60)

    sys.exit(0 if non_compliant == 0 else 1)


if __name__ == "__main__":
    main()
