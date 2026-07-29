#!/usr/bin/env python3
"""
Control: Internal CodeArtifact package does not allow publishing versions
already present in external public sources (dependency-confusion
protection). Applies to packages in repositories that have an external
connection (e.g. npm-store, pypi-store) to a public registry. For such
packages, originConfiguration.restrictions.publish should be BLOCK so
internal users cannot publish a version that shadows/conflicts with what
already exists upstream. Repositories with no external connection are not
exposed to this risk and are marked not applicable.
"""

import argparse
import csv
import sys
from datetime import datetime

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "CodeArtifact Package Blocks Publish Of Versions Present In External Sources"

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
    """Map a ClientError to a short, human-readable reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "AccessDenied": "Access denied - insufficient IAM permissions",
        "ThrottlingException": "Throttled by AWS API - request rate exceeded",
        "InvalidClientTokenId": "Invalid/expired credentials for this region",
        "ResourceNotFoundException": "Resource not found (may have been deleted)",
        "ValidationException": "CodeArtifact not available/valid in this region",
    }
    return code, reasons.get(code, f"AWS error ({code})")


def build_package_arn(region, domain_owner, domain, repository, pkg_format, namespace, package):
    ns_segment = f"{namespace}/" if namespace else ""
    return f"arn:aws:codeartifact:{region}:{domain_owner}:package/{domain}/{repository}/{pkg_format}/{ns_segment}{package}"


def evaluate_package(pkg, ext_connection_names):
    """Return (status, evidence) for one package in a repo with external connections."""
    pkg_format = pkg.get("format", "unknown")
    namespace = pkg.get("namespace")
    package = pkg.get("package", "unknown")
    full_name = f"{namespace}/{package}" if namespace else package

    publish_restriction = pkg.get("originConfiguration", {}).get("restrictions", {}).get("publish", "ALLOW")
    conns = ", ".join(ext_connection_names)

    if publish_restriction == "BLOCK":
        return "COMPLIANT", f"Publish origin control is BLOCK for '{full_name}' ({pkg_format})"

    return "NON_COMPLIANT", (
        f"Publish origin control is {publish_restriction} for '{full_name}' ({pkg_format}) "
        f"in a repository with external connection(s) [{conns}] - internal publish could "
        f"shadow/conflict with a version already present in the public source"
    )


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("codeartifact", region_name=region)
            domains = []
            for page in client.get_paginator("list_domains").paginate():
                domains.extend(page.get("domains", []))
        except (ClientError, EndpointConnectionError) as e:
            reason = classify_error(e)[1] if isinstance(e, ClientError) else "CodeArtifact endpoint not available in this region"
            skipped += 1
            results.append({
                "Region": region, "Package": "N/A", "PackageArn": "N/A",
                "Status": "SKIPPED", "Evidence": reason,
            })
            continue
        except NoCredentialsError:
            skipped += 1
            results.append({
                "Region": region, "Package": "N/A", "PackageArn": "N/A",
                "Status": "SKIPPED", "Evidence": "No valid credentials available",
            })
            continue

        for domain in tqdm(domains, desc=f"  {region}", leave=False):
            domain_name = domain["name"]
            domain_owner = domain.get("owner", account_id)

            try:
                repos = []
                paginator = client.get_paginator("list_repositories_in_domain")
                for page in paginator.paginate(domain=domain_name, domainOwner=domain_owner):
                    repos.extend(page.get("repositories", []))
            except ClientError as e:
                _, reason = classify_error(e)
                skipped += 1
                results.append({
                    "Region": region, "Package": f"domain:{domain_name}", "PackageArn": "N/A",
                    "Status": "SKIPPED", "Evidence": f"Could not list repositories: {reason}",
                })
                continue

            for repo in repos:
                repo_name = repo["name"]
                ext_conns = repo.get("externalConnections", [])

                if not ext_conns:
                    skipped += 1
                    results.append({
                        "Region": region, "Package": f"{domain_name}/{repo_name}", "PackageArn": "N/A",
                        "Status": "SKIPPED",
                        "Evidence": "Repository has no external connection - not exposed to public source version shadowing risk",
                    })
                    continue

                ext_names = [c.get("externalConnectionName", "unknown") for c in ext_conns]

                try:
                    packages = []
                    paginator = client.get_paginator("list_packages")
                    for page in paginator.paginate(domain=domain_name, domainOwner=domain_owner, repository=repo_name):
                        packages.extend(page.get("packages", []))
                except ClientError as e:
                    _, reason = classify_error(e)
                    skipped += 1
                    results.append({
                        "Region": region, "Package": f"{domain_name}/{repo_name}", "PackageArn": "N/A",
                        "Status": "SKIPPED", "Evidence": f"Could not list packages: {reason}",
                    })
                    continue

                if not packages:
                    skipped += 1
                    results.append({
                        "Region": region, "Package": f"{domain_name}/{repo_name}", "PackageArn": "N/A",
                        "Status": "SKIPPED", "Evidence": "Repository has external connection(s) but contains no packages",
                    })
                    continue

                for pkg in packages:
                    total_checked += 1
                    pkg_arn = build_package_arn(
                        region, domain_owner, domain_name, repo_name,
                        pkg.get("format", "unknown"), pkg.get("namespace"), pkg.get("package", "unknown"),
                    )
                    try:
                        status, evidence = evaluate_package(pkg, ext_names)
                        if status == "COMPLIANT":
                            compliant += 1
                        else:
                            non_compliant += 1
                    except Exception as e:
                        status = "SKIPPED"
                        evidence = f"Could not evaluate package: {e}"
                        skipped += 1

                    ns = pkg.get("namespace")
                    pkg_label = f"{domain_name}/{repo_name}/{ns + '/' if ns else ''}{pkg.get('package', 'unknown')}"
                    results.append({
                        "Region": region, "Package": pkg_label, "PackageArn": pkg_arn,
                        "Status": status, "Evidence": evidence,
                    })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codeartifact_publish_origin_control_{account_id}_{timestamp}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "Package", "PackageArn", "Status", "Evidence"]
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
    parser.add_argument("-R", "--role-arn", help="IAM role ARN to assume", default=None)
    args = parser.parse_args()

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
        regions = get_regions(session)
    except (ClientError, NoCredentialsError) as e:
        print(f"FATAL: Could not establish session/credentials - {e}")
        sys.exit(1)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control       : {CONTROL_NAME}")
    print(f"Account       : {account_id}")
    print(f"Total Checked : {total_checked}")
    print(f"Compliant     : {compliant}")
    print(f"Non-Compliant : {non_compliant}")
    print(f"Skipped       : {skipped}")
    print(f"Overall       : {overall}")
    print(f"CSV Report    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
