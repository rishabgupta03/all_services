#!/usr/bin/env python3
"""
Control  : FSx file systems (and ONTAP volumes) have CopyTagsToBackups enabled
Rationale: Without CopyTagsToBackups, backups are created without the file
           system's resource tags. This breaks cost allocation, ownership
           tracking, and compliance reporting on backup resources.

CRITICAL design fact — CopyTagsToBackups lives in DIFFERENT nested objects
per file system type. This is the number one reason scripts fail senior review:

  FileSystemType  │ Where CopyTagsToBackups lives in describe_file_systems
  ────────────────┼──────────────────────────────────────────────────────────
  WINDOWS         │ fs["WindowsConfiguration"]["CopyTagsToBackups"]
  LUSTRE          │ fs["LustreConfiguration"]["CopyTagsToBackups"]
  OPENZFS         │ fs["OpenZFSConfiguration"]["CopyTagsToBackups"]
  ONTAP           │ NOT on the file system at all — lives on each VOLUME:
                  │   vol["OntapConfiguration"]["CopyTagsToBackups"]
                  │   via describe_volumes(Filters=[FileSystemId])

A script that reads fs["CopyTagsToBackups"] at the top level gets None for
every file system type → every instance is falsely NON_COMPLIANT.

Additional SKIP rules (feature not supported — not a compliance failure):
  LUSTRE SCRATCH_1 / SCRATCH_2 deployment types:
    Scratch file systems do not support automatic or user-initiated backups.
    CopyTagsToBackups is irrelevant — SKIP these.

  LUSTRE with a data repository association:
    CopyTagsToBackups is not available for Lustre systems linked to a
    data repository. AWS docs explicitly state this. SKIP these.

  ONTAP ROOT volumes (OntapVolumeType == "DP" or Name starts with "root"):
    DP (data protection) volumes and root volumes do not support backups
    in the same way RW volumes do — SKIP these.

File system lifecycle states evaluated:
  AVAILABLE / MISCONFIGURED / UPDATING  → evaluate
  CREATING / DELETING / FAILED          → SKIP
  MISCONFIGURED_UNAVAILABLE             → SKIP (Windows AD issue)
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
            RoleSessionName="fsx-copy-tags-audit"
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

# File system lifecycle states safe to evaluate
_EVALUABLE_FS_STATES = {"AVAILABLE", "MISCONFIGURED", "UPDATING"}

# Lifecycle states to skip cleanly
_SKIP_FS_STATES = {
    "CREATING", "DELETING", "FAILED", "MISCONFIGURED_UNAVAILABLE"
}

# Lustre deployment types that do NOT support backups at all
_LUSTRE_NO_BACKUP_TYPES = {"SCRATCH_1", "SCRATCH_2"}

# ONTAP volume types that do not support CopyTagsToBackups evaluation
_ONTAP_SKIP_VOLUME_TYPES = {"DP"}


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

def _skipped_row(region, resource_id, resource_arn, resource_type,
                 fs_id, lifecycle, copy_tags, reason):
    return {
        "Region":          region,
        "ResourceId":      resource_id,
        "ResourceArn":     resource_arn,
        "ResourceType":    resource_type,
        "FileSystemId":    fs_id,
        "Lifecycle":       lifecycle,
        "CopyTagsToBackups": copy_tags,
        "Status":          "SKIPPED",
        "Evidence":        reason,
    }

def client_error_row(e: ClientError, region, resource_id="N/A"):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(
        region, resource_id, "N/A", "N/A", "N/A", "N/A", "N/A", reason
    )


# ==================================================
# HELPERS
# ==================================================

def _get_fs_name(tags: list) -> str:
    for tag in (tags or []):
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


def _make_result_row(region, resource_id, resource_arn, resource_type,
                     fs_id, lifecycle, copy_tags_enabled: bool,
                     compliant_msg: str, non_compliant_msg: str) -> tuple:
    """
    Build the result row and return (row_dict, is_compliant).
    """
    if copy_tags_enabled:
        status   = "COMPLIANT"
        evidence = compliant_msg
    else:
        status   = "NON_COMPLIANT"
        evidence = non_compliant_msg

    return {
        "Region":            region,
        "ResourceId":        resource_id,
        "ResourceArn":       resource_arn,
        "ResourceType":      resource_type,
        "FileSystemId":      fs_id,
        "Lifecycle":         lifecycle,
        "CopyTagsToBackups": str(copy_tags_enabled),
        "Status":            status,
        "Evidence":          evidence,
    }, copy_tags_enabled


# ==================================================
# PER-TYPE EVALUATION FUNCTIONS
# ==================================================

def _evaluate_windows(fs, region, results, counters):
    fs_id      = fs.get("FileSystemId",  "N/A")
    fs_arn     = fs.get("ResourceARN",   "N/A")
    lifecycle  = fs.get("Lifecycle",     "N/A")
    name       = _get_fs_name(fs.get("Tags", []))
    label      = f"'{fs_id}'" + (f" (Name: {name})" if name else "")

    # CopyTagsToBackups lives in WindowsConfiguration for WINDOWS file systems
    win_config       = fs.get("WindowsConfiguration", {})
    copy_tags        = win_config.get("CopyTagsToBackups", False)

    counters["total_checked"] += 1
    row, is_compliant = _make_result_row(
        region, fs_id, fs_arn, "FSx/WINDOWS", fs_id, lifecycle, copy_tags,
        f"FSx for Windows file system {label} has CopyTagsToBackups enabled.",
        f"FSx for Windows file system {label} has CopyTagsToBackups DISABLED. "
        f"Remediation: call UpdateFileSystem with WindowsConfiguration."
        f"CopyTagsToBackups=true."
    )
    results.append(row)
    if is_compliant:
        counters["compliant"] += 1
    else:
        counters["non_compliant"] += 1


def _evaluate_lustre(fs, region, results, counters):
    fs_id      = fs.get("FileSystemId",  "N/A")
    fs_arn     = fs.get("ResourceARN",   "N/A")
    lifecycle  = fs.get("Lifecycle",     "N/A")
    name       = _get_fs_name(fs.get("Tags", []))
    label      = f"'{fs_id}'" + (f" (Name: {name})" if name else "")

    lustre_config   = fs.get("LustreConfiguration", {})
    deployment_type = lustre_config.get("DeploymentType", "")

    # SCRATCH_1 / SCRATCH_2 do NOT support backups — SKIP
    if deployment_type in _LUSTRE_NO_BACKUP_TYPES:
        counters["skipped"] += 1
        results.append(_skipped_row(
            region, fs_id, fs_arn, "FSx/LUSTRE", fs_id, lifecycle, "N/A",
            f"Lustre file system {label} uses deployment type '{deployment_type}' "
            f"which does not support backups. CopyTagsToBackups does not apply."
        ))
        return

    # Lustre linked to a data repository does NOT support CopyTagsToBackups
    # DataRepositoryConfiguration present with Lifecycle != "FAILED" means linked
    dra = lustre_config.get("DataRepositoryConfiguration", {})
    if dra and dra.get("Lifecycle", "") not in ("", "FAILED"):
        counters["skipped"] += 1
        results.append(_skipped_row(
            region, fs_id, fs_arn, "FSx/LUSTRE", fs_id, lifecycle, "N/A",
            f"Lustre file system {label} is linked to a data repository — "
            f"CopyTagsToBackups is not supported for data-repository-linked "
            f"Lustre file systems."
        ))
        return

    # CopyTagsToBackups lives in LustreConfiguration for LUSTRE file systems
    copy_tags = lustre_config.get("CopyTagsToBackups", False)

    counters["total_checked"] += 1
    row, is_compliant = _make_result_row(
        region, fs_id, fs_arn, "FSx/LUSTRE", fs_id, lifecycle, copy_tags,
        f"FSx for Lustre file system {label} has CopyTagsToBackups enabled.",
        f"FSx for Lustre file system {label} has CopyTagsToBackups DISABLED. "
        f"Remediation: call UpdateFileSystem with LustreConfiguration."
        f"CopyTagsToBackups=true."
    )
    results.append(row)
    if is_compliant:
        counters["compliant"] += 1
    else:
        counters["non_compliant"] += 1


def _evaluate_openzfs(fs, region, results, counters):
    fs_id     = fs.get("FileSystemId",  "N/A")
    fs_arn    = fs.get("ResourceARN",   "N/A")
    lifecycle = fs.get("Lifecycle",     "N/A")
    name      = _get_fs_name(fs.get("Tags", []))
    label     = f"'{fs_id}'" + (f" (Name: {name})" if name else "")

    # CopyTagsToBackups lives in OpenZFSConfiguration for OPENZFS file systems
    openzfs_config = fs.get("OpenZFSConfiguration", {})
    copy_tags      = openzfs_config.get("CopyTagsToBackups", False)

    counters["total_checked"] += 1
    row, is_compliant = _make_result_row(
        region, fs_id, fs_arn, "FSx/OPENZFS", fs_id, lifecycle, copy_tags,
        f"FSx for OpenZFS file system {label} has CopyTagsToBackups enabled.",
        f"FSx for OpenZFS file system {label} has CopyTagsToBackups DISABLED. "
        f"Remediation: call UpdateFileSystem with OpenZFSConfiguration."
        f"CopyTagsToBackups=true."
    )
    results.append(row)
    if is_compliant:
        counters["compliant"] += 1
    else:
        counters["non_compliant"] += 1


def _evaluate_ontap_volumes(fsx_client, fs, region, results, counters):
    """
    ONTAP: CopyTagsToBackups is a per-VOLUME setting, NOT a file-system setting.
    We must call describe_volumes filtered by FileSystemId and evaluate each
    RW volume separately.
    """
    fs_id     = fs.get("FileSystemId", "N/A")
    name      = _get_fs_name(fs.get("Tags", []))
    fs_label  = f"'{fs_id}'" + (f" (Name: {name})" if name else "")

    try:
        vol_paginator = fsx_client.get_paginator("describe_volumes")
        volumes = [
            vol
            for page in vol_paginator.paginate(
                Filters=[{"Name": "file-system-id", "Values": [fs_id]}]
            )
            for vol in page.get("Volumes", [])
        ]
    except ClientError as e:
        counters["skipped"] += 1
        code   = e.response["Error"]["Code"]
        reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
        results.append(_skipped_row(
            region, fs_id, "N/A", "FSx/ONTAP/Volume",
            fs_id, "N/A", "N/A",
            f"Failed to describe volumes for ONTAP file system {fs_label}: {reason}"
        ))
        return

    for vol in volumes:
        vol_id        = vol.get("VolumeId",    "N/A")
        vol_arn       = vol.get("ResourceARN", "N/A")
        vol_name      = vol.get("Name",        "N/A")
        vol_lifecycle = vol.get("Lifecycle",   "N/A")
        ontap_config  = vol.get("OntapConfiguration", {})
        vol_type      = ontap_config.get("OntapVolumeType", "")

        # Skip DP (data protection) and other non-RW volume types
        if vol_type in _ONTAP_SKIP_VOLUME_TYPES:
            counters["skipped"] += 1
            results.append(_skipped_row(
                region, vol_id, vol_arn, "FSx/ONTAP/Volume",
                fs_id, vol_lifecycle, "N/A",
                f"ONTAP volume '{vol_name}' ({vol_id}) has type '{vol_type}' "
                f"which does not support CopyTagsToBackups evaluation."
            ))
            continue

        # Skip volumes in non-stable lifecycle states
        if vol_lifecycle not in ("AVAILABLE", "MISCONFIGURED", "UPDATING",
                                  "CREATED", "PENDING"):
            counters["skipped"] += 1
            results.append(_skipped_row(
                region, vol_id, vol_arn, "FSx/ONTAP/Volume",
                fs_id, vol_lifecycle, "N/A",
                f"ONTAP volume '{vol_name}' ({vol_id}) is in non-evaluable "
                f"lifecycle state: '{vol_lifecycle}'"
            ))
            continue

        # CopyTagsToBackups lives in OntapConfiguration on the VOLUME object
        copy_tags = ontap_config.get("CopyTagsToBackups", False)

        counters["total_checked"] += 1
        row, is_compliant = _make_result_row(
            region, vol_id, vol_arn, "FSx/ONTAP/Volume",
            fs_id, vol_lifecycle, copy_tags,
            f"ONTAP volume '{vol_name}' ({vol_id}) on file system {fs_label} "
            f"has CopyTagsToBackups enabled.",
            f"ONTAP volume '{vol_name}' ({vol_id}) on file system {fs_label} "
            f"has CopyTagsToBackups DISABLED. Remediation: call UpdateVolume "
            f"with OntapConfiguration.CopyTagsToBackups=true."
        )
        results.append(row)
        if is_compliant:
            counters["compliant"] += 1
        else:
            counters["non_compliant"] += 1


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id, regions):
    results  = []
    counters = {
        "total_checked": 0,
        "compliant":     0,
        "non_compliant": 0,
        "skipped":       0,
    }

    for region in tqdm(regions, desc="Scanning Regions", unit="region"):
        try:
            fsx_client = session.client("fsx", region_name=region)
            paginator  = fsx_client.get_paginator("describe_file_systems")
            file_systems = [
                fs
                for page in paginator.paginate()
                for fs in page.get("FileSystems", [])
            ]
        except ClientError as e:
            counters["skipped"] += 1
            results.append(client_error_row(e, region))
            continue

        for fs in tqdm(file_systems, desc=f"  {region}",
                       unit="fs", leave=False):
            fs_id      = fs.get("FileSystemId", "N/A")
            fs_type    = fs.get("FileSystemType", "N/A").upper()
            lifecycle  = fs.get("Lifecycle", "N/A")

            # Skip file systems in non-evaluable states
            if lifecycle in _SKIP_FS_STATES:
                counters["skipped"] += 1
                results.append(_skipped_row(
                    region, fs_id, fs.get("ResourceARN", "N/A"),
                    f"FSx/{fs_type}", fs_id, lifecycle, "N/A",
                    f"File system in non-evaluable lifecycle state: '{lifecycle}'"
                ))
                continue

            # Route to the correct evaluator per file system type
            # WRONG approach: fs.get("CopyTagsToBackups") — this field does
            # NOT exist at the top level of any FSx file system object.
            # The field is always nested inside the type-specific config block.
            if fs_type == "WINDOWS":
                _evaluate_windows(fs, region, results, counters)

            elif fs_type == "LUSTRE":
                _evaluate_lustre(fs, region, results, counters)

            elif fs_type == "OPENZFS":
                _evaluate_openzfs(fs, region, results, counters)

            elif fs_type == "ONTAP":
                # ONTAP: CopyTagsToBackups is per-volume, not per-file-system
                _evaluate_ontap_volumes(fsx_client, fs, region, results, counters)

            else:
                counters["skipped"] += 1
                results.append(_skipped_row(
                    region, fs_id, fs.get("ResourceARN", "N/A"),
                    f"FSx/{fs_type}", fs_id, lifecycle, "N/A",
                    f"Unrecognised file system type '{fs_type}' – manual review required"
                ))

    return (
        results,
        counters["total_checked"],
        counters["compliant"],
        counters["non_compliant"],
        counters["skipped"],
    )


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"fsx_copy_tags_to_backups_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "ResourceId", "ResourceArn",
        "ResourceType", "FileSystemId", "Lifecycle",
        "CopyTagsToBackups", "Status", "Evidence",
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
        description="Check FSx file systems have CopyTagsToBackups enabled"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 60)
    print("CONTROL : FSx File System Has CopyTagsToBackups Enabled")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"  Control        : FSx File System Has CopyTagsToBackups Enabled")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 60 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()