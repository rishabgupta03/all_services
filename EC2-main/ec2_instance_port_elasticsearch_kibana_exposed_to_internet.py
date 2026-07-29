#!/usr/bin/env python3
"""
Check ID : ec2_instance_port_elasticsearch_kibana_exposed_to_internet
Title    : EC2 instance does not allow ingress from the Internet to Elasticsearch and Kibana ports (TCP 9200, 9300, 5601)
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError
from tqdm import tqdm

CHECK_ID = "ec2_instance_port_elasticsearch_kibana_exposed_to_internet"
TITLE = "EC2 instance does not allow ingress from the Internet to Elasticsearch and Kibana ports (TCP 9200, 9300, 5601)"
PORTS = [(9200, 9200), (9300, 9300), (5601, 5601)]
PORT_LABEL = 'Elasticsearch/Kibana ports (TCP 9200/9300/5601)'

# ==================================================
# AUTH
# ==================================================

def get_session(role_arn=None):
    if role_arn:
        sts = boto3.client("sts")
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
    """Turn a ClientError into a short, human-readable SKIPPED reason
    instead of dumping a raw traceback into the evidence column."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDenied", "UnauthorizedOperation", "AuthFailure"):
        return f"SKIPPED - access denied ({code})"
    if code in ("RequestLimitExceeded", "Throttling"):
        return f"SKIPPED - request throttled ({code})"
    if code in ("InvalidSnapshot.NotFound", "InvalidAMIID.NotFound"):
        return f"SKIPPED - resource not found ({code})"
    return f"SKIPPED - {code}"

def is_open_to_internet(perm):
    """True if a single security-group IpPermission entry allows
    0.0.0.0/0 or ::/0."""
    for r in perm.get("IpRanges", []):
        if r.get("CidrIp") == "0.0.0.0/0":
            return True
    for r in perm.get("Ipv6Ranges", []):
        if r.get("CidrIpv6") == "::/0":
            return True
    return False


def sg_exposes_ports(sg, ports):
    """Check one security group's ingress rules against the target ports.
    Returns (is_exposed, reason)."""
    for perm in sg.get("IpPermissions", []):
        if not is_open_to_internet(perm):
            continue

        proto = perm.get("IpProtocol")
        if proto == "-1":
            return True, "all traffic (protocol -1) open to the Internet"

        from_p, to_p = perm.get("FromPort"), perm.get("ToPort")
        if from_p is None or to_p is None:
            continue

        for p_from, p_to in ports:
            if from_p <= p_to and to_p >= p_from:
                return True, f"port range {from_p}-{to_p} open to the Internet"

    return False, ""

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

    print(f"\nRegions to scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning regions"):
        try:
            ec2 = session.client("ec2", region_name=region)

            sg_by_id = {}
            sg_paginator = ec2.get_paginator("describe_security_groups")
            for page in sg_paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    sg_by_id[sg["GroupId"]] = sg

            inst_paginator = ec2.get_paginator("describe_instances")
            instance_pages = inst_paginator.paginate(
                Filters=[{"Name": "instance-state-name",
                          "Values": ["pending", "running", "stopping", "stopped"]}]
            )

            for page in instance_pages:
                for reservation in page.get("Reservations", []):
                    for instance in reservation.get("Instances", []):
                        total_checked += 1
                        instance_id = instance.get("InstanceId", "N/A")
                        arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"

                        group_ids = [g["GroupId"] for g in instance.get("SecurityGroups", [])]
                        exposed, reason = False, ""
                        for gid in group_ids:
                            sg = sg_by_id.get(gid)
                            if not sg:
                                continue
                            exposed, reason = sg_exposes_ports(sg, PORTS)
                            if exposed:
                                break

                        if exposed:
                            status = "NON_COMPLIANT"
                            non_compliant += 1
                            evidence = f"{PORT_LABEL} exposed to the Internet - {reason}"
                        else:
                            status = "COMPLIANT"
                            compliant += 1
                            evidence = f"No attached security group exposes {PORT_LABEL} to the Internet"

                        results.append({
                            "Account": account_id,
                            "Region": region,
                            "ResourceId": instance_id,
                            "ResourceArn": arn,
                            "Status": status,
                            "Evidence": evidence,
                        })

        except ClientError as e:
            skipped += 1
            results.append({
                "Account": account_id,
                "Region": region,
                "ResourceId": "N/A",
                "ResourceArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e),
            })

    return results, total_checked, compliant, non_compliant, skipped

# ==================================================
# CSV
# ==================================================

def write_csv(results, account_id):
    filename = f"{CHECK_ID}_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceId", "ResourceArn", "Status", "Evidence"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename

# ==================================================
# MAIN
# ==================================================

def main():
    parser = argparse.ArgumentParser(description=TITLE)
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    csv_file = write_csv(results, account_id)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL        : {CHECK_ID}")
    print(f"TITLE          : {TITLE}")
    print(f"ACCOUNT        : {account_id}")
    print("=" * 60)
    print(f"Total Checked  : {total_checked}")
    print(f"Compliant      : {compliant}")
    print(f"Non-Compliant  : {non_compliant}")
    print(f"Skipped        : {skipped}")
    print(f"Overall Status : {overall}")
    print(f"CSV Generated  : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
