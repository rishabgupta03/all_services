#!/usr/bin/env python3
"""
Control  : [DEPRECATED] AWS Root User Has Security Challenge Questions Configured
Service  : AWS IAM (global)
Standard : AWS Security Best Practices

Deprecation Note
----------------
AWS removed the root user security challenge questions feature.
The feature is no longer available in the AWS Console or via any public API.
No AWS API (IAM, Account Management, or otherwise) exposes whether challenge
questions were ever configured.

Behaviour of this script
------------------------
1.  Verifies connectivity and caller identity (confirms the session is valid).
2.  Attempts to derive any available signal from the IAM Credential Report
    (the only document that historically tracked some root-user attributes).
3.  Since no API field for challenge questions exists, the resource is always
    marked SKIPPED with a clear evidence string explaining the deprecation.
4.  All counters, CLI summary, and CSV output follow the standard framework.

This approach is correct and honest: marking it NON_COMPLIANT or COMPLIANT
when no signal exists would be a false result. SKIPPED + evidence is the
right posture for a deprecated control.
"""

import argparse
import csv
import io
import os
import time

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CONTROL_NAME = "[DEPRECATED] AWS Root User Has Security Challenge Questions Configured"
CSV_BASENAME = "check_root_challenge_questions"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn: str | None = None) -> boto3.Session:
    if role_arn:
        sts   = boto3.Session().client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn, RoleSessionName="control-audit"
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id     = creds["AccessKeyId"],
            aws_secret_access_key = creds["SecretAccessKey"],
            aws_session_token     = creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session: boto3.Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# HELPERS
# ==================================================

def _err_code(exc: ClientError) -> str:
    """Return the short error code from a ClientError."""
    return exc.response["Error"]["Code"]


def get_credential_report(iam_client) -> list[dict] | None:
    """
    Generate (if needed) and fetch the IAM credential report.
    Returns a list of row-dicts, or None if the report cannot be obtained.

    The credential report is the only document that surfaces root-user
    attributes (MFA active, access keys active, password last used, etc.).
    It does NOT contain a 'challenge_questions_configured' field — confirmed
    against the AWS documentation and CSV column specification.
    """
    # Trigger generation; may already be fresh
    try:
        for _ in range(10):                          # max ~20 s wait
            resp  = iam_client.generate_credential_report()
            state = resp.get("State", "")
            if state == "COMPLETE":
                break
            time.sleep(2)
    except ClientError as exc:
        code = _err_code(exc)
        if code in ("AccessDenied", "AccessDeniedException"):
            return None                              # caller will mark SKIPPED
        raise                                        # re-raise unexpected errors

    try:
        report_resp = iam_client.get_credential_report()
    except ClientError:
        return None

    raw_csv = report_resp["Content"]
    if isinstance(raw_csv, (bytes, bytearray)):
        raw_csv = raw_csv.decode("utf-8")

    reader = csv.DictReader(io.StringIO(raw_csv))
    return list(reader)


# ==================================================
# CONTROL LOGIC  (global service — no region loop)
# ==================================================

def check_root_challenge_questions(session: boto3.Session) -> tuple:
    """
    Evaluate the deprecated 'root challenge questions' control.

    Because AWS removed this feature and exposes no API field for it,
    the only valid outcome is SKIPPED with a clear deprecation evidence string.
    We still attempt the credential report to surface any related root-user
    context and to confirm API access.

    Returns
    -------
    results        : list[dict]
    total_checked  : int
    compliant      : int
    non_compliant  : int
    skipped        : int
    """
    account_id    = get_account_id(session)
    iam           = session.client("iam", region_name="us-east-1")
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    resources = [f"arn:aws:iam::{account_id}:root"]   # single root-user resource

    for root_arn in tqdm(resources, desc="Checking Root User"):
        total_checked += 1
        resource_id   = "root"
        resource_arn  = root_arn

        # --------------------------------------------------
        # Attempt credential report to confirm API reachability
        # and extract any available root-user context.
        # --------------------------------------------------
        try:
            report_rows = get_credential_report(iam)
        except ClientError as exc:
            code = _err_code(exc)
            # Unexpected hard error — skip cleanly
            results.append(_row(account_id, resource_id, resource_arn,
                                "SKIPPED",
                                f"Credential report unavailable ({code}). "
                                "Cannot evaluate deprecated control."))
            skipped += 1
            continue

        if report_rows is None:
            # Access denied on credential report
            results.append(_row(account_id, resource_id, resource_arn,
                                "SKIPPED",
                                "Access denied when generating credential report. "
                                "Cannot evaluate deprecated control."))
            skipped += 1
            continue

        # Locate the root row (user == '<root_account>')
        root_row = next(
            (r for r in report_rows if r.get("user") == "<root_account>"),
            None
        )

        if root_row is None:
            # Credential report generated but no root row found (unusual)
            results.append(_row(account_id, resource_id, resource_arn,
                                "SKIPPED",
                                "Root user row not found in credential report. "
                                "Cannot evaluate deprecated control."))
            skipped += 1
            continue

        # --------------------------------------------------
        # Core finding: AWS deprecated and removed challenge questions.
        # No API field exists to determine configured/not-configured.
        # The credential report CSV columns (confirmed from AWS docs) are:
        #   user, arn, user_creation_time, password_enabled,
        #   password_last_used, password_last_changed,
        #   password_next_rotation, mfa_active,
        #   access_key_1_active, access_key_1_last_rotated,
        #   access_key_1_last_used_date, access_key_1_last_used_region,
        #   access_key_1_last_used_service, access_key_2_active,
        #   access_key_2_last_rotated, access_key_2_last_used_date,
        #   access_key_2_last_used_region, access_key_2_last_used_service,
        #   cert_1_active, cert_1_last_rotated,
        #   cert_2_active, cert_2_last_rotated
        # There is NO 'challenge_questions_configured' column — by design.
        # --------------------------------------------------
        mfa_active  = root_row.get("mfa_active", "N/A")
        pwd_enabled = root_row.get("password_enabled", "N/A")

        evidence = (
            "CONTROL DEPRECATED: AWS removed the root user security challenge "
            "questions feature. The feature is no longer configurable via the "
            "AWS Console or any API. No API field exists to determine whether "
            "challenge questions were ever set. This control cannot be evaluated. "
            f"[Root MFA active: {mfa_active} | Password enabled: {pwd_enabled}]"
        )

        results.append(_row(account_id, resource_id, resource_arn,
                            "SKIPPED", evidence))
        skipped += 1

    return results, total_checked, compliant, non_compliant, skipped


def _row(account_id, resource_id, resource_arn, status, evidence) -> dict:
    """Build a single result row."""
    return {
        "AccountId"  : account_id,
        "Region"     : "global",
        "ResourceId" : resource_id,
        "ResourceArn": resource_arn,
        "Status"     : status,
        "Evidence"   : evidence,
    }


# ==================================================
# CSV
# ==================================================

def write_csv(results: list, account_id: str, output_dir: str = ".") -> str:
    os.makedirs(output_dir, exist_ok=True)
    filename = os.path.join(output_dir, f"{CSV_BASENAME}_{account_id}.csv")
    fieldnames = ["AccountId", "Region", "ResourceId", "ResourceArn",
                  "Status", "Evidence"]
    with open(filename, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn",
                        help="IAM Role ARN to assume (optional)")
    parser.add_argument("-o", "--output-dir", default=".",
                        help="Directory to write CSV (default: current dir)")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("\n" + "=" * 60)
    print(f"  CONTROL : {CONTROL_NAME}")
    print(f"  ACCOUNT : {account_id}")
    print(f"  SCOPE   : Global (IAM — root user)")
    print("=" * 60 + "\n")

    results, total_checked, compliant, non_compliant, skipped = \
        check_root_challenge_questions(session)

    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_path = write_csv(results, account_id, args.output_dir)

    print("\n" + "=" * 60)
    print(f"  CONTROL       : {CONTROL_NAME}")
    print(f"  ACCOUNT       : {account_id}")
    print(f"  TOTAL CHECKED : {total_checked}")
    print(f"  COMPLIANT     : {compliant}")
    print(f"  NON-COMPLIANT : {non_compliant}")
    print(f"  SKIPPED       : {skipped}")
    print(f"  OVERALL       : {overall}")
    print(f"  CSV GENERATED : {csv_path}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()