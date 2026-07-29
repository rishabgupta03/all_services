#!/usr/bin/env python3
"""
Control  : FSx file systems have CopyTagsToVolumes enabled
Rationale: When CopyTagsToVolumes is enabled, all tags on the FSx file system
           are automatically propagated to every child volume. Without this,
           volumes lack the cost allocation, ownership, and compliance tags
           present on their parent file system, breaking tag-based governance.

CRITICAL design fact — CopyTagsToVolumes exists ONLY on FSx for OpenZFS:

  FileSystemType  │ CopyTagsToVolumes supported?
  ────────────────┼─────────────────────────────────────────────────────────
  OPENZFS         │ YES  → fs["OpenZFSConfiguration"]["CopyTagsToVolumes"]
  WINDOWS         │ NO   → concept does not exist → SKIPPED
  LUSTRE          │ NO   → concept does not exist → SKIPPED
  ONTAP           │ NO   → ONTAP volumes have their own independent tagging
                  │         via describe_volumes → SKIPPED

The single most common wrong approach:
  Reading fs.get("CopyTagsToVolumes") at the top level of the file system
  object. This field does NOT exist there for ANY file system type. Every
  file system would return None/False → all marked NON_COMPLIANT → massive
  false positives on every WINDOWS, LUSTRE, and ONTAP file system in the account.

Correct field path for OpenZFS:
  fs["OpenZFSConfiguration"]["CopyTagsToVolumes"]  (bool, default False)

File system lifecycle states evaluated:
  AVAILABLE / MISCONFIGURED / UPDATING  → evaluate (stable, config is readable)
  CREATING / DELETING / FAILED          → SKIP (state not final or broken)
  MISCONFIGURED_UNAVAILABLE             → SKIP (Windows AD — irrelevant here,
                                          but handled defensively)

No file systems in a region → nothing to evaluate, not an error.
"""

import boto3
import argparse
import csv
import sys
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base  = boto3.Session()
        sts   = base.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="fsx-copy-tags-volumes-audit"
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
    return [
        r["RegionName"]
        for r in ec2.describe_regions(AllRegions=True)["Regions"]
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# CONSTANTS
# ==================================================

# Only OPENZFS supports CopyTagsToVolumes — all others are SKIPPED
_SUPPORTED_TYPE  = "OPENZFS"

# File system types where the feature does not exist — not a compliance failure
_UNSUPPORTED_TYPES = {"WINDOWS", "LUSTRE", "ONTAP"}

# Lifecycle states where evaluation is meaningful
_EVALUABLE_STATES = {"AVAILABLE", "MISCONFIGURED", "UPDATING"}

# Lifecycle states to skip cleanly
_SKIP_STATES = {
    "CREATING", "DELETING", "FAILED", "MISCONFIGURED_UNAVAILABLE"
}


# ==================================================
# ERROR HANDLING  –  compact, code-aware
# ==================================================

_ERROR_REASONS = {
    "AccessDenied":                "Access denied",
    "AccessDeniedException":       "Access denied",
    "AuthFailure":                 "Authentication failure",
    "UnauthorizedOperation":       "Unauthorized operation",
    "InvalidClientTokenId":        "Invalid credentials / token",
    "OptInRequired":               "Region not opted-in",
    "RequestExpired":              "Request expired – check system clock",
    "Throttling":                  "API throttled – retry later",
    "ServiceUnavailableException": "Service temporarily unavailable",
}

def _skipped_row(region, fs_id, fs_arn, fs_type, lifecycle, copy_tags, reason):
    return {
        "Region":            region,
        "FileSystemId":      fs_id,
        "FileSystemArn":     fs_arn,
        "FileSystemType":    fs_type,
        "Lifecycle":         lifecycle,
        "CopyTagsToVolumes": copy_tags,
        "Status":            "SKIPPED",
        "Evidence":          reason,
    }

def client_error_row(e: ClientError, region):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, "N/A", "N/A", "N/A", "N/A", "N/A", reason)


# ==================================================
# HELPERS
# ==================================================

def _get_fs_name(tags: list) -> str:
    for tag in (tags or []):
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results       = []
    total_checked = 0
    compliant     = 0
    non_compliant = 0
    skipped       = 0

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            fsx_client   = session.client("fsx", region_name=region)
            paginator    = fsx_client.get_paginator("describe_file_systems")
            file_systems = [
                fs
                for page in paginator.paginate()
                for fs in page.get("FileSystems", [])
            ]
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        for fs in tqdm(file_systems, desc=f"  {region}",
                       unit="fs", leave=False):
            fs_id     = fs.get("FileSystemId",   "N/A")
            fs_arn    = fs.get("ResourceARN",     "N/A")
            fs_type   = fs.get("FileSystemType",  "N/A").upper()
            lifecycle = fs.get("Lifecycle",       "N/A")
            name      = _get_fs_name(fs.get("Tags", []))
            label     = f"'{fs_id}'" + (f" (Name: {name})" if name else "")

            # ── Skip non-evaluable lifecycle states ───────────────────────────
            if lifecycle in _SKIP_STATES:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"File system in non-evaluable lifecycle state: '{lifecycle}'"
                ))
                continue

            # ── SKIP file system types where feature does not exist ────────────
            # WINDOWS, LUSTRE, and ONTAP do not have CopyTagsToVolumes at all.
            # Marking them NON_COMPLIANT would be a false positive — the feature
            # simply does not exist for these types.
            if fs_type in _UNSUPPORTED_TYPES:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"FSx for {fs_type} does not support CopyTagsToVolumes — "
                    f"this feature is exclusive to FSx for OpenZFS. "
                    f"Control does not apply to this file system type."
                ))
                continue

            # ── Unknown type — skip defensively ──────────────────────────────
            if fs_type != _SUPPORTED_TYPE:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"Unrecognised file system type '{fs_type}' – "
                    f"manual review required"
                ))
                continue

            # ── CORE COMPLIANCE CHECK — OPENZFS only ──────────────────────────
            # CopyTagsToVolumes lives in OpenZFSConfiguration for OPENZFS.
            # It is a boolean, defaulting to False when not explicitly set.
            #
            # Wrong approach: fs.get("CopyTagsToVolumes", False)
            #   → always returns False/None (field does not exist at top level)
            #   → every file system marked NON_COMPLIANT regardless of reality
            #
            # Correct approach: read from the nested OpenZFSConfiguration block
            openzfs_config   = fs.get("OpenZFSConfiguration", {})
            copy_tags_to_vol = openzfs_config.get("CopyTagsToVolumes", False)

            total_checked += 1

            if copy_tags_to_vol:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"FSx for OpenZFS file system {label} has CopyTagsToVolumes "
                    f"enabled. All file system tags are automatically propagated "
                    f"to child volumes."
                )
            else:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"FSx for OpenZFS file system {label} has CopyTagsToVolumes "
                    f"DISABLED. File system tags are NOT propagated to child "
                    f"volumes, breaking tag-based cost allocation and governance. "
                    f"Remediation: call UpdateFileSystem with "
                    f"OpenZFSConfiguration.CopyTagsToVolumes=true."
                )

            results.append({
                "Region":            region,
                "FileSystemId":      fs_id,
                "FileSystemArn":     fs_arn,
                "FileSystemType":    fs_type,
                "Lifecycle":         lifecycle,
                "CopyTagsToVolumes": str(copy_tags_to_vol),
                "Status":            status,
                "Evidence":          evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"fsx_copy_tags_to_volumes_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "FileSystemId", "FileSystemArn",
        "FileSystemType", "Lifecycle", "CopyTagsToVolumes",
        "Status", "Evidence",
    ]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check FSx file systems have CopyTagsToVolumes enabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 60)
    print("CONTROL : FSx File System Has CopyTagsToVolumes Enabled")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print(f"SCOPE   : FSx for OpenZFS only (WINDOWS/LUSTRE/ONTAP → SKIPPED)")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control        : FSx File System Has CopyTagsToVolumes Enabled")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}  (OpenZFS file systems only)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 60 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()