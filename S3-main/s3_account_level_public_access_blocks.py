#!/usr/bin/env python3
"""
Control : S3 account level block public access ignores public ACLs
          and restricts public buckets

Logic   :
  This is an ACCOUNT-LEVEL check — one result for the entire account.
  It specifically checks TWO of the four BPA settings:

    IgnorePublicAcls      = True  → required ✅
    RestrictPublicBuckets = True  → required ✅

  Note: This control does NOT require BlockPublicAcls or BlockPublicPolicy
  to be True. Only the two settings above are in scope.

  COMPLIANT     → Both IgnorePublicAcls=True AND RestrictPublicBuckets=True
  NON_COMPLIANT → Either or both are False
  NON_COMPLIANT → NoSuchPublicAccessBlockConfiguration (never configured)
  SKIPPED       → Access denied or unexpected API error

  What these two settings do:
    IgnorePublicAcls:
      Causes S3 to IGNORE all public ACLs on buckets and objects.
      Even if a bucket has a public ACL, S3 treats it as private.
      Protects against accidental public ACL grants.

    RestrictPublicBuckets:
      Restricts public and cross-account access that is granted via
      any public bucket or access point policies.
      Prevents cross-account access even if the bucket policy allows it.

  API notes:
    - Client: s3control with region us-east-1 (account-level endpoint)
    - Single call: get_public_access_block(AccountId=account_id)
    - No pagination — returns one config block for the whole account
    - NoSuchPublicAccessBlockConfiguration → BPA never set → NON_COMPLIANT
    - ARN: arn:aws:s3:::account-level-bpa (constructed — no real ARN exists)
"""

import argparse
import csv
import sys

import boto3
from botocore.exceptions import ClientError

CONTROL_NAME = ("S3 account level block public access ignores public ACLs "
                "and restricts public buckets")

REQUIRED_SETTINGS = ["IgnorePublicAcls", "RestrictPublicBuckets"]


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
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id    = get_account_id(session)
    results       = []
    total_checked = compliant = non_compliant = skipped = 0

    # Account-level BPA is global — use us-east-1 endpoint
    resource_arn = f"arn:aws:s3:::account/{account_id}/public-access-block"

    print(f"\nChecking account-level S3 Block Public Access...\n")

    try:
        client = session.client("s3control", region_name="us-east-1")
        resp   = client.get_public_access_block(AccountId=account_id)
        bpa    = resp.get("PublicAccessBlockConfiguration", {})

        ignore_public_acls    = bpa.get("IgnorePublicAcls", False)
        restrict_public_bkts  = bpa.get("RestrictPublicBuckets", False)

        # Also capture the other two for context in CSV
        block_public_acls     = bpa.get("BlockPublicAcls", False)
        block_public_policy   = bpa.get("BlockPublicPolicy", False)

        total_checked += 1
        failed = []
        if not ignore_public_acls:
            failed.append("IgnorePublicAcls=False")
        if not restrict_public_bkts:
            failed.append("RestrictPublicBuckets=False")

        if not failed:
            compliant += 1
            status   = "COMPLIANT"
            evidence = (
                "Both required account-level BPA settings are True: "
                "IgnorePublicAcls=True — S3 ignores all public ACLs "
                "on buckets and objects across the entire account; "
                "RestrictPublicBuckets=True — S3 restricts public and "
                "cross-account access granted via public bucket or "
                "access point policies. "
                f"Other settings for context: "
                f"BlockPublicAcls={block_public_acls}, "
                f"BlockPublicPolicy={block_public_policy}."
            )
        else:
            non_compliant += 1
            status   = "NON_COMPLIANT"
            evidence = (
                f"{len(failed)} required setting(s) not enabled: "
                f"{'; '.join(failed)}. "
                "Both IgnorePublicAcls and RestrictPublicBuckets must be "
                "True at the account level to comply with this control. "
                f"Current values — "
                f"IgnorePublicAcls={ignore_public_acls}, "
                f"RestrictPublicBuckets={restrict_public_bkts}, "
                f"BlockPublicAcls={block_public_acls}, "
                f"BlockPublicPolicy={block_public_policy}."
            )

        results.append(_row(
            account_id, resource_arn,
            str(block_public_acls),
            str(ignore_public_acls),
            str(block_public_policy),
            str(restrict_public_bkts),
            status, evidence,
        ))

    except ClientError as e:
        code = e.response["Error"]["Code"]

        if code == "NoSuchPublicAccessBlockConfiguration":
            # BPA never configured at account level — all settings False
            non_compliant += 1
            total_checked += 1
            results.append(_row(
                account_id, resource_arn,
                "False", "False", "False", "False",
                "NON_COMPLIANT",
                "Account-level Block Public Access has never been "
                "configured (NoSuchPublicAccessBlockConfiguration). "
                "All four BPA settings default to False. "
                "Enable IgnorePublicAcls=True and "
                "RestrictPublicBuckets=True at the account level to "
                "comply with this control.",
            ))

        elif code in ("AccessDeniedException", "AuthFailure",
                      "UnauthorizedOperation"):
            skipped += 1
            results.append(_row(
                account_id, resource_arn,
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Access denied reading account-level BPA configuration: "
                f"{code}. Ensure s3:GetAccountPublicAccessBlock "
                "permission is granted.",
            ))

        else:
            skipped += 1
            results.append(_row(
                account_id, resource_arn,
                "N/A", "N/A", "N/A", "N/A",
                "SKIPPED",
                f"Unexpected API error: {code}.",
            ))

    return results, total_checked, compliant, non_compliant, skipped


def _row(account, resource_arn,
         block_acls, ignore_acls,
         block_policy, restrict_buckets,
         status, evidence):
    return {
        "Account":               account,
        "ResourceArn":           resource_arn,
        "BlockPublicAcls":       block_acls,
        "IgnorePublicAcls":      ignore_acls,
        "BlockPublicPolicy":     block_policy,
        "RestrictPublicBuckets": restrict_buckets,
        "Status":                status,
        "Evidence":              evidence,
    }


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename   = (f"s3_account_bpa_ignore_acls_restrict_buckets_"
                  f"{account_id}.csv")
    fieldnames = [
        "Account", "ResourceArn",
        "BlockPublicAcls", "IgnorePublicAcls",
        "BlockPublicPolicy", "RestrictPublicBuckets",
        "Status", "Evidence",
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
            "Check: S3 account-level BPA ignores public ACLs "
            "and restricts public buckets"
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