#!/usr/bin/env python3
"""
Control  : Kinesis Data Firehose delivery streams are encrypted at rest
Rationale: Firehose buffers records in interim storage before delivering them
           to the destination. Without SSE, that buffered data is unencrypted
           at rest, exposing potentially sensitive streaming data.

How AWS exposes this (the ONLY authoritative field):
  describe_delivery_stream → DeliveryStreamDescription
    → DeliveryStreamEncryptionConfiguration.Status

  Status values:
    ENABLED          → SSE is active        → COMPLIANT
    ENABLING         → SSE being turned on  → SKIPPED (transitional)
    ENABLING_FAILED  → SSE enable failed    → NON_COMPLIANT (encryption not active)
    DISABLED         → SSE off              → NON_COMPLIANT
    DISABLING        → SSE being turned off → SKIPPED (transitional)
    DISABLING_FAILED → SSE disable failed   → NON_COMPLIANT (still on, but broken)
    field absent     → SSE never configured → NON_COMPLIANT

CRITICAL source type distinction — the most common wrong logic:
  DeliveryStreamType == "KinesisStreamAsSource":
    When a Kinesis Data Stream is the source, Firehose does NOT store data at
    rest. The data stays in the Kinesis stream (which has its own SSE). Firehose
    reads the already-decrypted data from the stream in flight.
    → SSE on Firehose itself does NOT apply and CANNOT be enabled
    → StartDeliveryStreamEncryption returns an error for these streams
    → Must be SKIPPED, not NON_COMPLIANT
    A wrong script marks every KinesisStreamAsSource stream NON_COMPLIANT,
    which is a false positive that will immediately be caught by a senior.

  DeliveryStreamType == "DirectPut" (and all other types):
    Firehose receives data directly and buffers it at rest.
    → SSE must be enabled → evaluate normally

Stream statuses skipped:
  CREATING  → stream not yet ready, config not final
  DELETING  → stream being deleted, no longer relevant

Enumeration:
  list_delivery_streams returns names only (paginated).
  describe_delivery_stream is called per stream for full detail.
  Both APIs use the 'firehose' boto3 client.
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
            RoleSessionName="firehose-encryption-audit"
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

# SSE status that means encryption is fully active
_COMPLIANT_STATUS = "ENABLED"

# SSE statuses that are transitional — evaluation not meaningful
_SKIP_SSE_STATUSES = {"ENABLING", "DISABLING"}

# SSE statuses that mean encryption is definitively not active
_NON_COMPLIANT_SSE_STATUSES = {"DISABLED", "ENABLING_FAILED", "DISABLING_FAILED"}

# Delivery stream source type that makes SSE inapplicable on Firehose itself
_KINESIS_SOURCE_TYPE = "KinesisStreamAsSource"

# Delivery stream statuses where evaluation is not meaningful
_SKIP_STREAM_STATUSES = {"CREATING", "DELETING"}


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

def _skipped_row(region, stream_name, stream_arn, stream_type,
                 stream_status, sse_status, reason):
    return {
        "Region":          region,
        "StreamName":      stream_name,
        "StreamArn":       stream_arn,
        "StreamType":      stream_type,
        "StreamStatus":    stream_status,
        "SSEStatus":       sse_status,
        "KeyType":         "N/A",
        "KeyArn":          "N/A",
        "Status":          "SKIPPED",
        "Evidence":        reason,
    }

def client_error_row(e: ClientError, region, stream_name="N/A"):
    code   = e.response["Error"]["Code"]
    reason = _ERROR_REASONS.get(code, f"ClientError: {code}")
    return _skipped_row(region, stream_name, "N/A", "N/A", "N/A", "N/A", reason)


# ==================================================
# HELPERS
# ==================================================

def _paginate_stream_names(client) -> list:
    """
    list_delivery_streams is paginated via ExclusiveStartDeliveryStreamName.
    It does not use the standard NextToken paginator pattern.
    We handle the manual pagination correctly here.
    """
    names     = []
    kwargs    = {}
    while True:
        resp  = client.list_delivery_streams(**kwargs)
        names.extend(resp.get("DeliveryStreamNames", []))
        if not resp.get("HasMoreDeliveryStreams", False):
            break
        # Use the last name returned as the exclusive start for the next page
        kwargs = {"ExclusiveStartDeliveryStreamName": names[-1]}
    return names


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
            client       = session.client("firehose", region_name=region)
            stream_names = _paginate_stream_names(client)
        except ClientError as e:
            skipped += 1
            results.append(client_error_row(e, region))
            continue

        if not stream_names:
            continue  # No streams in this region

        for name in tqdm(stream_names, desc=f"  {region}",
                         unit="stream", leave=False):
            # ── Fetch full stream details ─────────────────────────────────────
            try:
                desc        = client.describe_delivery_stream(
                    DeliveryStreamName=name
                )["DeliveryStreamDescription"]
            except ClientError as e:
                skipped += 1
                results.append(client_error_row(e, region, name))
                continue

            stream_arn    = desc.get("DeliveryStreamARN",    "N/A")
            stream_type   = desc.get("DeliveryStreamType",   "N/A")
            stream_status = desc.get("DeliveryStreamStatus", "N/A")

            # ── Skip streams in non-stable states ─────────────────────────────
            if stream_status in _SKIP_STREAM_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, name, stream_arn, stream_type, stream_status,
                    "N/A",
                    f"Stream in non-evaluable state: '{stream_status}'"
                ))
                continue

            # ── CRITICAL: Skip KinesisStreamAsSource streams ──────────────────
            # When the source is a Kinesis Data Stream, Firehose does NOT
            # buffer data at rest — the data stays in the upstream stream.
            # SSE is therefore the responsibility of the Kinesis stream, not
            # Firehose. You cannot enable SSE on a KinesisStreamAsSource stream.
            # Marking these NON_COMPLIANT is a false positive.
            if stream_type == _KINESIS_SOURCE_TYPE:
                skipped += 1
                src_arn = (
                    desc.get("Source", {})
                        .get("KinesisStreamSourceDescription", {})
                        .get("KinesisStreamARN", "unknown")
                )
                results.append(_skipped_row(
                    region, name, stream_arn, stream_type, stream_status,
                    "N/A",
                    f"Stream source is a Kinesis Data Stream (ARN: {src_arn}). "
                    f"Firehose does not store data at rest for this source type — "
                    f"SSE is the responsibility of the upstream Kinesis stream. "
                    f"This control does not apply."
                ))
                continue

            # ── Read the ONLY authoritative SSE field ─────────────────────────
            # DeliveryStreamEncryptionConfiguration is only present when SSE
            # has been configured (enabled or in a transition state).
            # If absent, SSE was never configured → NON_COMPLIANT.
            sse_config  = desc.get("DeliveryStreamEncryptionConfiguration", {})
            sse_status  = sse_config.get("Status", "DISABLED")
            key_type    = sse_config.get("KeyType",  "N/A")
            key_arn     = sse_config.get("KeyARN",   "N/A")

            # ── Skip transitional SSE states ──────────────────────────────────
            # ENABLING / DISABLING: SSE state is not yet final
            if sse_status in _SKIP_SSE_STATUSES:
                skipped += 1
                results.append(_skipped_row(
                    region, name, stream_arn, stream_type, stream_status,
                    sse_status,
                    f"SSE is in transitional state '{sse_status}' – "
                    f"re-evaluate once the operation completes"
                ))
                continue

            # ── Core compliance decision ──────────────────────────────────────
            total_checked += 1

            if sse_status == _COMPLIANT_STATUS:
                compliant += 1
                status   = "COMPLIANT"
                evidence = (
                    f"Delivery stream '{name}' has SSE enabled "
                    f"(Status: {sse_status}, KeyType: {key_type}"
                    f"{', KeyArn: ' + key_arn if key_arn != 'N/A' else ''})."
                )

            elif sse_status in _NON_COMPLIANT_SSE_STATUSES:
                non_compliant += 1
                status   = "NON_COMPLIANT"
                if sse_status == "DISABLED":
                    detail = (
                        "SSE has never been enabled or was explicitly disabled. "
                        "Data buffered in Firehose is unencrypted at rest."
                    )
                elif sse_status == "ENABLING_FAILED":
                    detail = (
                        "SSE enable attempt failed. Data is NOT encrypted at rest. "
                        "Check KMS key permissions and retry StartDeliveryStreamEncryption."
                    )
                else:  # DISABLING_FAILED
                    detail = (
                        "SSE disable attempt failed. Encryption state is inconsistent. "
                        "Manual review and remediation required."
                    )
                evidence = (
                    f"Delivery stream '{name}' does NOT have SSE active "
                    f"(Status: {sse_status}). {detail} "
                    f"Remediation: call StartDeliveryStreamEncryption with "
                    f"KeyType=AWS_OWNED_CMK (or CUSTOMER_MANAGED_CMK with a KMS ARN)."
                )

            else:
                # Unknown SSE status — treat conservatively
                non_compliant += 1
                status   = "NON_COMPLIANT"
                evidence = (
                    f"Delivery stream '{name}' has an unexpected SSE status "
                    f"value: '{sse_status}'. Expected ENABLED for compliance."
                )

            results.append({
                "Region":       region,
                "StreamName":   name,
                "StreamArn":    stream_arn,
                "StreamType":   stream_type,
                "StreamStatus": stream_status,
                "SSEStatus":    sse_status,
                "KeyType":      key_type,
                "KeyArn":       key_arn,
                "Status":       status,
                "Evidence":     evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"firehose_encryption_{account_id}_{ts}.csv"
    fields   = [
        "Account", "Region", "StreamName", "StreamArn",
        "StreamType", "StreamStatus", "SSEStatus",
        "KeyType", "KeyArn", "Status", "Evidence",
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
        description="Check Kinesis Firehose delivery streams are encrypted at rest"
    )
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume for the audit")
    args = parser.parse_args()

    session    = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions    = get_regions(session)

    print("=" * 58)
    print("CONTROL : Kinesis Firehose Delivery Stream Encrypted at Rest")
    print(f"ACCOUNT : {account_id}")
    print(f"REGIONS : {len(regions)} enabled region(s) found")
    print("=" * 58)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall  = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 58)
    print("SUMMARY")
    print("=" * 58)
    print(f"  Control        : Kinesis Firehose Delivery Stream Encrypted at Rest")
    print(f"  Account        : {account_id}")
    print(f"  Total Checked  : {total_checked}")
    print(f"  Compliant      : {compliant}")
    print(f"  Non-Compliant  : {non_compliant}")
    print(f"  Skipped        : {skipped}")
    print(f"  Overall Status : {overall}")
    print(f"  CSV Report     : {csv_file}")
    print("=" * 58 + "\n")

    sys.exit(0 if overall == "COMPLIANT" else 1)


if __name__ == "__main__":
    main()
