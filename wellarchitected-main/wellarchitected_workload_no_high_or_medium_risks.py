#!/usr/bin/env python3
"""
Control : wellarchitected_workload_no_high_or_medium_risks
Service : AWS Well-Architected Tool
Logic   : A workload is NON_COMPLIANT if any of its lens reviews report
          one or more HIGH or MEDIUM risk items. The Well-Architected
          Tool is only available in a subset of regions, so unsupported
          regions are marked SKIPPED rather than failing the whole run.
"""

import argparse
import csv
import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "wellarchitected_workload_no_high_or_medium_risks"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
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
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]


# ==================================================
# HELPERS
# ==================================================

def classify_error(e):
    """Handles ClientError plus generic connectivity errors (e.g. the
    Well-Architected Tool endpoint not existing in a given region)."""
    if isinstance(e, ClientError):
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"Access denied ({code})"
        if code in ("InvalidClientTokenId", "AuthFailure", "ExpiredToken"):
            return f"Auth error ({code})"
        if code in ("ThrottlingException", "Throttling", "RequestLimitExceeded"):
            return f"Throttled ({code})"
        return f"Error: {code}"
    return "Service not available/reachable in this region"


def add_row(results, account_id, region, resource_id, arn, status, evidence):
    results.append({
        "Account": account_id,
        "Region": region,
        "ResourceId": resource_id,
        "ResourceArn": arn,
        "Status": status,
        "Evidence": evidence,
    })


def list_workloads(client):
    workloads, next_token = [], None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        resp = client.list_workloads(**kwargs)
        workloads.extend(resp.get("WorkloadSummaries", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
    return workloads


def list_lens_reviews(client, workload_id):
    reviews, next_token = [], None
    while True:
        kwargs = {"WorkloadId": workload_id}
        if next_token:
            kwargs["NextToken"] = next_token
        resp = client.list_lens_reviews(**kwargs)
        reviews.extend(resp.get("LensReviewSummaries", []))
        next_token = resp.get("NextToken")
        if not next_token:
            break
    return reviews


# ==================================================
# CONTROL LOGIC
# ==================================================

def check_control(session, account_id):
    regions = get_regions(session)
    results = []
    total_checked = compliant = non_compliant = skipped = 0

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("wellarchitected", region_name=region)
            workloads = list_workloads(client)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            add_row(results, account_id, region, "N/A", "N/A", "SKIPPED", classify_error(e))
            continue

        for wl in workloads:
            workload_id = wl["WorkloadId"]
            arn = wl.get("WorkloadArn", f"arn:aws:wellarchitected:{region}:{account_id}:workload/{workload_id}")
            total_checked += 1

            try:
                lens_reviews = list_lens_reviews(client, workload_id)
                high_total = sum(lr.get("RiskCounts", {}).get("HIGH", 0) for lr in lens_reviews)
                medium_total = sum(lr.get("RiskCounts", {}).get("MEDIUM", 0) for lr in lens_reviews)

                if high_total == 0 and medium_total == 0:
                    status = "COMPLIANT"
                    evidence = f"No HIGH or MEDIUM risks across {len(lens_reviews)} lens review(s)"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    evidence = f"HIGH risks={high_total}, MEDIUM risks={medium_total} across {len(lens_reviews)} lens review(s)"
                    non_compliant += 1

            except (ClientError, EndpointConnectionError) as e:
                total_checked -= 1
                skipped += 1
                status, evidence = "SKIPPED", classify_error(e)

            add_row(results, account_id, region, workload_id, arn, status, evidence)

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================

def write_csv(control_name, account_id, results):
    filename = f"{control_name}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def print_summary(control_name, account_id, total_checked, compliant, non_compliant, skipped, csv_file):
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    print("\n" + "=" * 60)
    print(f"CONTROL: {control_name}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {csv_file}")
    print("=" * 60 + "\n")


# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=f"Check: {CONTROL_NAME}")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, account_id)

    csv_file = write_csv(CONTROL_NAME, account_id, results)
    print_summary(CONTROL_NAME, account_id, total_checked, compliant, non_compliant, skipped, csv_file)


if __name__ == "__main__":
    main()
