#!/usr/bin/env python3
"""
Control: CDKToolkit CloudFormation stack has bootstrap version 21 or higher.

CDK bootstrapping deploys a CloudFormation stack (named "CDKToolkit" by
default) per region. That stack's template normally exposes a Stack
Output called "BootstrapVersion". Legacy (pre-"modern bootstrap") stacks
from early CDK v1 predate that Output, so as a fallback this script reads
the SSM Parameter at /cdk-bootstrap/<qualifier>/version, which every
bootstrap template version writes regardless of age. The qualifier is
read from the stack's own Parameters (default "hnb659fds" if not set).

A region where the CDKToolkit stack does not exist at all is treated as
SKIPPED (CDK never bootstrapped there = not applicable), not
NON_COMPLIANT. Change that in evaluate_bootstrap_stack() if your control
requires every region to be bootstrapped.
"""

import argparse
import csv
import boto3
from botocore.config import Config
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "CDKToolkit CloudFormation Stack Has Bootstrap Version 21 or Higher"

STACK_NAME = "CDKToolkit"        # default CDK bootstrap stack name
MIN_BOOTSTRAP_VERSION = 21
DEFAULT_QUALIFIER = "hnb659fds"  # CDK's default qualifier if none was customized

BOTO_CONFIG = Config(retries={"max_attempts": 8, "mode": "adaptive"})


# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts", config=BOTO_CONFIG)
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts", config=BOTO_CONFIG).get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1", config=BOTO_CONFIG)
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e, context=""):
    """
    Turns a ClientError into a short, human-readable evidence string.
    One place to maintain error meaning -> no repeated try/except sprawl.
    """
    code = e.response.get("Error", {}).get("Code", "Unknown")
    friendly = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AccessDeniedException": "Access denied - insufficient permissions",
        "UnauthorizedOperation": "Not authorized to perform this operation",
        "ThrottlingException": "Request throttled by AWS API (exhausted retries)",
        "Throttling": "Request throttled by AWS API (exhausted retries)",
        "InvalidClientTokenId": "Invalid credentials for this region/account",
    }.get(code, f"AWS error ({code})")
    return f"{context}: {friendly}" if context else friendly


def get_stack_output(stack, key):
    for output in stack.get("Outputs", []) or []:
        if output.get("OutputKey") == key:
            return output.get("OutputValue")
    return None


def get_stack_parameter(stack, key, default=None):
    for param in stack.get("Parameters", []) or []:
        if param.get("ParameterKey") == key:
            return param.get("ParameterValue")
    return default


def get_version_from_ssm(ssm_client, qualifier):
    """Fallback lookup for legacy bootstrap stacks with no BootstrapVersion Output."""
    param_name = f"/cdk-bootstrap/{qualifier}/version"
    try:
        resp = ssm_client.get_parameter(Name=param_name)
        return resp["Parameter"]["Value"], None
    except ClientError as e:
        return None, classify_error(e, f"SSM lookup of {param_name} failed")


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_bootstrap_stack(cfn_client, ssm_client, region):
    """Returns (status, evidence) for the CDKToolkit stack in one region."""
    try:
        stacks = cfn_client.describe_stacks(StackName=STACK_NAME)["Stacks"]
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        message = e.response.get("Error", {}).get("Message", "")
        if code == "ValidationError" and "does not exist" in message:
            return "SKIPPED", "CDKToolkit stack not found in this region - CDK not bootstrapped here"
        return "SKIPPED", classify_error(e, "Unable to describe CDKToolkit stack")

    if not stacks:
        return "SKIPPED", "CDKToolkit stack not found in this region - CDK not bootstrapped here"

    stack = stacks[0]
    status = stack.get("StackStatus", "")
    if status in ("ROLLBACK_COMPLETE", "DELETE_COMPLETE"):
        return "SKIPPED", f"CDKToolkit stack is in {status} state - not a usable bootstrap"

    version_str = get_stack_output(stack, "BootstrapVersion")
    source = "stack Output 'BootstrapVersion'"

    if version_str is None:
        qualifier = get_stack_parameter(stack, "Qualifier", DEFAULT_QUALIFIER)
        version_str, ssm_error = get_version_from_ssm(ssm_client, qualifier)
        source = f"SSM parameter /cdk-bootstrap/{qualifier}/version"
        if version_str is None:
            return "SKIPPED", (
                "Could not determine bootstrap version: no 'BootstrapVersion' stack "
                f"Output, and {ssm_error}"
            )

    try:
        version_num = int(version_str)
    except (TypeError, ValueError):
        return "SKIPPED", f"Bootstrap version value '{version_str}' from {source} is not a valid integer"

    if version_num >= MIN_BOOTSTRAP_VERSION:
        return "COMPLIANT", f"Bootstrap version {version_num} (>= {MIN_BOOTSTRAP_VERSION}) via {source}"

    return "NON_COMPLIANT", f"Bootstrap version {version_num} is below required {MIN_BOOTSTRAP_VERSION} (via {source})"


def check_control(session):
    regions = get_regions(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        total_checked += 1
        try:
            cfn_client = session.client("cloudformation", region_name=region, config=BOTO_CONFIG)
            ssm_client = session.client("ssm", region_name=region, config=BOTO_CONFIG)
            status, evidence = evaluate_bootstrap_stack(cfn_client, ssm_client, region)
        except Exception as e:
            # Catch-all so one unexpected region-level failure never aborts the scan.
            status, evidence = "SKIPPED", f"Unexpected error while evaluating this region: {e}"

        if status == "COMPLIANT":
            compliant += 1
        elif status == "NON_COMPLIANT":
            non_compliant += 1
        else:
            skipped += 1

        results.append({
            "Region": region,
            "ResourceId": STACK_NAME,
            "ResourceArn": "N/A",
            "Status": status,
            "Evidence": evidence,
        })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"cdktoolkit_bootstrap_version_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"],
            })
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

    print("=" * 70)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 70)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    filename = write_csv(account_id, results)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)
    print(f"Control        : {CONTROL_NAME}")
    print(f"Account        : {account_id}")
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Report     : {filename}")
    print("=" * 70)


if __name__ == "__main__":
    main()