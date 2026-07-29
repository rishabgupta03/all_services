#!/usr/bin/env python3

"""
Check ID : elbv2_ssl_listeners
Title    : ELBv2 Application Load Balancer listeners use HTTPS
           or redirect HTTP to HTTPS
"""

import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError
import boto3

CONTROL_NAME = "ELBv2 Application Load Balancer listeners use HTTPS or redirect HTTP to HTTPS"

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="elbv2-ssl-listeners-audit"
        )

        creds = assumed["Credentials"]

        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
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

def error_code(exc):
    """Pull a clean error code out of a ClientError, fallback to str(exc)."""
    try:
        return exc.response["Error"]["Code"]
    except Exception:
        return str(exc)


def listener_is_https(listener):
    return listener.get("Protocol") == "HTTPS"


def listener_redirects_to_https(listener):
    """
    For an HTTP listener, check whether its default action is a
    redirect to HTTPS (the standard, recommended remediation pattern).
    """
    for action in listener.get("DefaultActions", []):
        if action.get("Type") != "redirect":
            continue

        redirect_cfg = action.get("RedirectConfig", {})
        if redirect_cfg.get("Protocol") == "HTTPS":
            return True

    return False


def evaluate_listener(listener):
    """
    Returns (is_compliant, evidence) for a single ALB listener.
    Only HTTP/HTTPS listeners are relevant to this control.
    """
    protocol = listener.get("Protocol")

    if protocol == "HTTPS":
        return True, "Listener uses HTTPS"

    if protocol == "HTTP":
        if listener_redirects_to_https(listener):
            return True, "HTTP listener redirects to HTTPS"
        return False, "HTTP listener does not redirect to HTTPS"

    # Non HTTP/HTTPS listener on an ALB (unusual, but handle gracefully)
    return None, f"Listener protocol {protocol} not applicable to this control"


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
            client = session.client("elbv2", region_name=region)
            paginator = client.get_paginator("describe_load_balancers")
            load_balancers = []
            for page in paginator.paginate():
                load_balancers.extend(page.get("LoadBalancers", []))

        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": f"Could not list load balancers: {error_code(e)}"
            })
            continue

        for lb in load_balancers:

            if lb.get("Type") != "application":
                # NLB / GLB listeners (TCP/UDP/TLS) are out of scope for this control
                continue

            lb_arn = lb["LoadBalancerArn"]
            lb_name = lb.get("LoadBalancerName", "N/A")

            try:
                listener_paginator = client.get_paginator("describe_listeners")
                listeners = []
                for page in listener_paginator.paginate(LoadBalancerArn=lb_arn):
                    listeners.extend(page.get("Listeners", []))

            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "ResourceId": lb_name,
                    "ResourceArn": lb_arn,
                    "Status": "SKIPPED",
                    "Evidence": f"Could not describe listeners: {error_code(e)}"
                })
                continue

            if not listeners:
                skipped += 1
                results.append({
                    "Region": region,
                    "ResourceId": lb_name,
                    "ResourceArn": lb_arn,
                    "Status": "SKIPPED",
                    "Evidence": "No listeners configured on this load balancer"
                })
                continue

            for listener in listeners:

                total_checked += 1
                listener_arn = listener.get("ListenerArn", "N/A")
                port = listener.get("Port", "N/A")
                resource_id = f"{lb_name}:{port}"

                is_compliant, evidence = evaluate_listener(listener)

                if is_compliant is None:
                    status = "SKIPPED"
                    skipped += 1
                elif is_compliant:
                    status = "COMPLIANT"
                    compliant += 1
                else:
                    status = "NON_COMPLIANT"
                    non_compliant += 1

                results.append({
                    "Region": region,
                    "ResourceId": resource_id,
                    "ResourceArn": listener_arn,
                    "Status": status,
                    "Evidence": evidence
                })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"elbv2_ssl_listeners_{account_id}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
        )
        writer.writeheader()

        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "ResourceId": row["ResourceId"],
                "ResourceArn": row["ResourceArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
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

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n====================================================")
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("====================================================")
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("====================================================\n")


if __name__ == "__main__":
    main()
