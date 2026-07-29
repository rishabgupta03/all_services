#!/usr/bin/env python3
"""
Control: SageMaker Endpoint Configuration Has All Production Variants
         With At Least Two Initial Instances
Checks every SageMaker endpoint configuration in every enabled region.
An endpoint configuration is COMPLIANT only if every one of its
ProductionVariants has InitialInstanceCount >= 2.

A single variant with InitialInstanceCount = 1 makes the entire
endpoint configuration NON_COMPLIANT, regardless of how many other
variants are correctly configured.

SERVERLESS VARIANTS:
SageMaker also supports serverless inference variants (using
ServerlessConfig instead of InitialInstanceCount). These do not have
a fixed instance count by design - AWS manages scaling automatically.
Serverless variants are SKIPPED for this specific check since the
control is about initial instance count, which is not applicable to
serverless configurations. If ALL variants in a config are serverless,
the entire config is SKIPPED.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SageMaker Endpoint Configuration Has All Production Variants With At Least Two Initial Instances"
MIN_INSTANCES = 2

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
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "ThrottlingException": "Request throttled by AWS",
        "ValidationException": "Validation error - endpoint config may be malformed",
        "ResourceNotFound": "Endpoint configuration not found (may have been deleted mid-scan)",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_endpoint_config(config_name, production_variants):
    """
    Returns (status, evidence) based on all ProductionVariants.
    Every non-serverless variant must have InitialInstanceCount >= 2.
    """
    if not production_variants:
        return "SKIPPED", "No ProductionVariants found in endpoint configuration"

    non_compliant_variants = []
    skipped_variants = []     # serverless variants
    evaluated_variants = []

    for variant in production_variants:
        variant_name = variant.get("VariantName", "unnamed")

        # Serverless variants use ServerlessConfig, not InitialInstanceCount
        if "ServerlessConfig" in variant:
            skipped_variants.append(variant_name)
            continue

        instance_count = variant.get("InitialInstanceCount")

        if instance_count is None:
            skipped_variants.append(f"{variant_name} (no InitialInstanceCount)")
            continue

        evaluated_variants.append(variant_name)

        if instance_count < MIN_INSTANCES:
            non_compliant_variants.append(
                f"{variant_name} (InitialInstanceCount={instance_count}, minimum={MIN_INSTANCES})"
            )

    # If everything was serverless/skipped and nothing was evaluated
    if not evaluated_variants and skipped_variants:
        return "SKIPPED", (
            f"All {len(skipped_variants)} variant(s) are serverless or have no instance count - "
            f"InitialInstanceCount check not applicable: {', '.join(skipped_variants)}"
        )

    if non_compliant_variants:
        skip_note = f" Serverless/skipped variants: {', '.join(skipped_variants)}." if skipped_variants else ""
        return "NON_COMPLIANT", (
            f"{len(non_compliant_variants)} variant(s) have fewer than {MIN_INSTANCES} initial instances: "
            f"{'; '.join(non_compliant_variants)}.{skip_note}"
        )

    skip_note = f" Serverless variants skipped: {', '.join(skipped_variants)}." if skipped_variants else ""
    return "COMPLIANT", (
        f"All {len(evaluated_variants)} production variant(s) have "
        f"InitialInstanceCount >= {MIN_INSTANCES}: {', '.join(evaluated_variants)}.{skip_note}"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("sagemaker", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "EndpointConfigName": "N/A", "EndpointConfigArn": "N/A",
                "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List endpoint configurations (paginated)
        try:
            configs = []
            paginator = client.get_paginator("list_endpoint_configs")
            for page in paginator.paginate():
                configs.extend(page.get("EndpointConfigs", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "EndpointConfigName": "N/A", "EndpointConfigArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list endpoint configurations - {classify_error(e)}",
            })
            continue

        if not configs:
            continue

        for config in configs:
            config_name = config.get("EndpointConfigName", "N/A")
            config_arn = config.get("EndpointConfigArn", "N/A")
            total_checked += 1

            # 2. Describe endpoint configuration to get ProductionVariants
            try:
                detail = client.describe_endpoint_config(
                    EndpointConfigName=config_name
                )
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "EndpointConfigName": config_name,
                    "EndpointConfigArn": config_arn, "Status": "SKIPPED",
                    "Evidence": f"Could not describe endpoint configuration - {classify_error(e)}",
                })
                continue

            production_variants = detail.get("ProductionVariants", [])
            status, evidence = evaluate_endpoint_config(config_name, production_variants)

            if status == "COMPLIANT":
                compliant += 1
            elif status == "NON_COMPLIANT":
                non_compliant += 1
            else:
                skipped += 1

            results.append({
                "Region": region, "EndpointConfigName": config_name,
                "EndpointConfigArn": config_arn,
                "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sagemaker_endpoint_config_instances_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "EndpointConfigName",
                           "EndpointConfigArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()