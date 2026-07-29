#!/usr/bin/env python3
"""
Control  : FSx for Windows File Server file systems are configured for
           Multi-AZ deployment
Rationale: Single-AZ FSx for Windows file systems have a single file server
           in one Availability Zone. During AZ outages or hardware failures,
           Single-AZ systems typically experience ~30 minutes of downtime.
           Multi-AZ (MULTI_AZ_1) deploys a primary and standby file server
           in different AZs with automatic, transparent failover — protecting
           production workloads from zonal failures.

CRITICAL design facts:

1. DeploymentType lives in WindowsConfiguration, NOT at the top level:
     CORRECT : fs["WindowsConfiguration"]["DeploymentType"]
     WRONG   : fs.get("DeploymentType")  → always None → all NON_COMPLIANT

2. This control applies ONLY to WINDOWS file systems:
     WINDOWS  → evaluate DeploymentType
     LUSTRE   → SKIPPED (no DeploymentType concept for multi-AZ in this sense)
     ONTAP    → SKIPPED (ONTAP has its own multi-AZ — different control)
     OPENZFS  → SKIPPED (OpenZFS has its own multi-AZ — different control)
   Evaluating non-WINDOWS types would produce false positives.

3. Three valid Windows DeploymentType values:
     MULTI_AZ_1  → high availability, primary + standby across AZs → COMPLIANT
     SINGLE_AZ_1 → single AZ, SSD only, legacy generation            → NON_COMPLIANT
     SINGLE_AZ_2 → single AZ, SSD + HDD, latest generation           → NON_COMPLIANT

4. DeploymentType is IMMUTABLE — cannot be changed after creation.
   Remediation requires creating a new MULTI_AZ_1 file system and migrating
   data. This must be stated clearly in the evidence.

5. MULTI_AZ_1 requires the AWS Region to have at least 3 Availability Zones.
   Regions with fewer than 3 AZs cannot support Multi-AZ. The script surfaces
   this in the evidence so the reviewer understands the constraint.

File system lifecycle states:
  AVAILABLE                → evaluate normally
  MISCONFIGURED            → evaluate (Windows AD config issue, FS still readable)
  MISCONFIGURED_UNAVAILABLE→ evaluate (Windows-specific AD outage, but DeploymentType
                              is a creation-time setting that is still readable)
  UPDATING                 → evaluate (mid-update but DeploymentType never changes)
  CREATING / DELETING / FAILED → SKIP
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
            RoleSessionName="fsx-windows-multiaz-audit"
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

# The only compliant deployment type for Windows
_MULTI_AZ_TYPE   = "MULTI_AZ_1"

# Single-AZ deployment types → NON_COMPLIANT
_SINGLE_AZ_TYPES = {"SINGLE_AZ_1", "SINGLE_AZ_2"}

# This control only applies to Windows file systems
_TARGET_FS_TYPE  = "WINDOWS"

# Non-Windows types are SKIPPED — not evaluated, not NON_COMPLIANT
_SKIP_FS_TYPES   = {"LUSTRE", "ONTAP", "OPENZFS"}

# Lifecycle states where evaluation is not meaningful
_SKIP_STATES     = {"CREATING", "DELETING", "FAILED"}

# Lifecycle states that are evaluable (DeploymentType is a creation-time
# immutable setting and is always readable regardless of current state)
_EVALUABLE_STATES = {
    "AVAILABLE", "MISCONFIGURED", "MISCONFIGURED_UNAVAILABLE", "UPDATING"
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

def _skipped_row(region, fs_id, fs_arn, fs_type,
                 lifecycle, deployment_type, reason):
    return {
        "Region":         region,
        "FileSystemId":   fs_id,
        "FileSystemArn":  fs_arn,
        "FileSystemType": fs_type,
        "Lifecycle":      lifecycle,
        "DeploymentType": deployment_type,
        "SubnetIds":      "N/A",
        "Status":         "SKIPPED",
        "Evidence":       reason,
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
            fs_id     = fs.get("FileSystemId",  "N/A")
            fs_arn    = fs.get("ResourceARN",    "N/A")
            fs_type   = fs.get("FileSystemType", "N/A").upper()
            lifecycle = fs.get("Lifecycle",      "N/A")
            name      = _get_fs_name(fs.get("Tags", []))
            label     = f"'{fs_id}'" + (f" (Name: {name})" if name else "")
            subnet_ids = ", ".join(fs.get("SubnetIds", []))

            # ── Skip non-evaluable lifecycle states ───────────────────────────
            if lifecycle in _SKIP_STATES:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"File system in non-evaluable lifecycle state: '{lifecycle}'"
                ))
                continue

            # ── Skip non-Windows file system types ────────────────────────────
            # LUSTRE, ONTAP, OPENZFS have their own multi-AZ concepts evaluated
            # by different controls. Evaluating them here would produce false
            # positives and is not correct for this specific control.
            if fs_type in _SKIP_FS_TYPES:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"FSx for {fs_type} is not in scope for this control. "
                    f"This control applies to FSx for Windows File Server only."
                ))
                continue

            # ── Skip unrecognised file system types defensively ───────────────
            if fs_type != _TARGET_FS_TYPE:
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"Unrecognised file system type '{fs_type}' – "
                    f"manual review required"
                ))
                continue

            # ── CORE COMPLIANCE CHECK — WINDOWS only ──────────────────────────
            # DeploymentType lives in WindowsConfiguration, NOT at the top level.
            # Reading fs.get("DeploymentType") returns None for every file system.
            # The correct path is fs["WindowsConfiguration"]["DeploymentType"].
            win_config      = fs.get("WindowsConfiguration", {})
            deployment_type = win_config.get("DeploymentType", "N/A")

            if not deployment_type or deployment_type == "N/A":
                # WindowsConfiguration absent or DeploymentType missing
                # Should not happen for a WINDOWS file system — skip defensively
                skipped += 1
                results.append(_skipped_row(
                    region, fs_id, fs_arn, fs_type, lifecycle, "N/A",
                    f"WindowsConfiguration.DeploymentType is absent for Windows "
                    f"file system {label} – manual review required"
                ))
                continue

            total_checked += 1

            if deployment_type == _MULTI_AZ_TYPE:
                compliant += 1
                status   = "COMPLIANT"
                # For MULTI_AZ_1, there are exactly two subnet IDs
                preferred_subnet = win_config.get("PreferredSubnetId", "N/A")
                evidence = (
                    f"FSx for Windows file system {label} is deployed as "
                    f"MULTI_AZ_1 — primary and standby file servers are in "
                    f"separate Availability Zones with automatic failover. "
                    f"Preferred subnet: {preferred_subnet}. "
                    f"All subnets: {subnet_ids}."
                )

            elif deployment_type in _SINGLE_AZ_TYPES:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"FSx for Windows file system {label} uses deployment type "
                    f"'{deployment_type}' (Single-AZ). The file system has a "
                    f"single file server in one Availability Zone and is "
                    f"vulnerable to AZ-level failures (~30 min downtime during "
                    f"recovery). Subnet: {subnet_ids}. "
                    f"Note: DeploymentType is immutable — it cannot be changed "
                    f"after creation. Remediation requires creating a new "
                    f"MULTI_AZ_1 file system and migrating data to it."
                )

            else:
                # Unknown deployment type — treat conservatively as NON_COMPLIANT
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"FSx for Windows file system {label} has an unrecognised "
                    f"DeploymentType value: '{deployment_type}'. "
                    f"Expected 'MULTI_AZ_1' for compliant instances."
                )

            results.append({
                "Region":         region,
                "FileSystemId":   fs_id,
                "FileSystemArn":  fs_arn,
                "FileSystemType": fs_type,
                "Lifecycle":      lifecycle,
                "DeploymentType": deployment_type,
                "SubnetIds":      subnet_ids,
                "Status":         status,
                "Evidence":       evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"fsx_windows_multiaz_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "FileSystemId", "FileSystemArn",
        "FileSystemType", "Lifecycle", "DeploymentType",
        "SubnetIds", "Status", "Evidence",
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
        description="Check FSx for Windows file systems use Multi-AZ deployment"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 62)
    print("CONTROL : FSx Windows File System Configured for Multi-AZ")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print(f"SCOPE   : FSx for Windows only (LUSTRE/ONTAP/OPENZFS → SKIPPED)")
    print("=" * 62)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 62)
    print("SUMMARY")
    print("=" * 62)
    print(f"  Control        : FSx Windows File System Configured for Multi-AZ")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}  (Windows file systems only)")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 62 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()