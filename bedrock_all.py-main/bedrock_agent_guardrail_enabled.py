#!/usr/bin/env python3
"""
Control      : Amazon Bedrock Agent uses a Guardrail to protect agent sessions
Scope        : Each Agent (DRAFT working config) + every published Alias, evaluated
               against the guardrailConfiguration of the exact agent VERSION the
               alias routes to (production traffic follows the alias, not DRAFT).
Author       : Cloud Security / Compliance Automation
"""

import argparse
import csv
from datetime import datetime, timezone

import boto3
from tqdm import tqdm
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

CONTROL_NAME = "Amazon Bedrock Agent - Guardrail Protects Agent Sessions"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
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
def classify_error(e):
    """Return a short, human-readable reason from a ClientError/other exception."""
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", str(e))
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return f"AccessDenied: {msg}"
        if code in ("OptInRequired", "AuthFailure", "UnrecognizedClientException"):
            return f"AuthIssue: {msg}"
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return f"Throttled: {msg}"
        return f"{code}: {msg}"
    if isinstance(e, EndpointConnectionError):
        return f"RegionUnavailable: {str(e)}"
    return f"Error: {str(e)}"


def has_guardrail(guardrail_config):
    """guardrailConfiguration is present only when a guardrail is attached."""
    return bool(guardrail_config and guardrail_config.get("guardrailIdentifier"))


# ==================================================
# CONTROL LOGIC
# ==================================================
def evaluate_draft(agent_summary, region, account_id):
    """Evaluate the agent's current DRAFT/working configuration."""
    agent_id = agent_summary.get("agentId", "N/A")
    agent_name = agent_summary.get("agentName", "N/A")
    arn = f"arn:aws:bedrock:{region}:{account_id}:agent/{agent_id}"
    guardrail_config = agent_summary.get("guardrailConfiguration")

    if not has_guardrail(guardrail_config):
        return {
            "Region": region, "ResourceType": "Agent-DRAFT", "ResourceId": f"{agent_name} ({agent_id})",
            "ResourceArn": arn, "Status": "SKIPPED",
            "Evidence": "No guardrailConfiguration on DRAFT - not applicable to this control"
        }

    return {
        "Region": region, "ResourceType": "Agent-DRAFT", "ResourceId": f"{agent_name} ({agent_id})",
        "ResourceArn": arn, "Status": "COMPLIANT",
        "Evidence": f"DRAFT protected by guardrail '{guardrail_config.get('guardrailIdentifier')}' "
                    f"(version {guardrail_config.get('guardrailVersion', 'N/A')})"
    }


def evaluate_alias(client, agent_id, agent_name, alias, region, account_id):
    """Evaluate the guardrail config of the SPECIFIC agent version an alias routes to."""
    alias_id = alias.get("agentAliasId", "N/A")
    alias_name = alias.get("agentAliasName", "N/A")
    arn = f"arn:aws:bedrock:{region}:{account_id}:agent-alias/{agent_id}/{alias_id}"
    resource_id = f"{agent_name}/{alias_name}"

    routing = alias.get("routingConfiguration") or []
    if not routing:
        return {
            "Region": region, "ResourceType": "Agent-Alias", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "SKIPPED",
            "Evidence": "Alias has no routing configuration (DISSOCIATED) - not applicable"
        }

    agent_version = routing[0].get("agentVersion", "DRAFT")

    try:
        if agent_version == "DRAFT":
            resp = client.get_agent(agentId=agent_id)
            guardrail_config = resp.get("agent", {}).get("guardrailConfiguration")
        else:
            resp = client.get_agent_version(agentId=agent_id, agentVersion=agent_version)
            guardrail_config = resp.get("agentVersion", {}).get("guardrailConfiguration")
    except ClientError as e:
        return {
            "Region": region, "ResourceType": "Agent-Alias", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "SKIPPED", "Evidence": classify_error(e)
        }

    if not has_guardrail(guardrail_config):
        return {
            "Region": region, "ResourceType": "Agent-Alias", "ResourceId": resource_id,
            "ResourceArn": arn, "Status": "SKIPPED",
            "Evidence": f"Alias routes to agent version '{agent_version}' which has no "
                        f"guardrailConfiguration - not applicable to this control"
        }

    return {
        "Region": region, "ResourceType": "Agent-Alias", "ResourceId": resource_id,
        "ResourceArn": arn, "Status": "COMPLIANT",
        "Evidence": f"Alias routes to agent version '{agent_version}', protected by guardrail "
                    f"'{guardrail_config.get('guardrailIdentifier')}' "
                    f"(version {guardrail_config.get('guardrailVersion', 'N/A')})"
    }


def check_control(session, account_id, regions):
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("bedrock-agent", region_name=region)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "N/A", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })
            continue

        try:
            agent_paginator = client.get_paginator("list_agents")
            for page in agent_paginator.paginate():
                for agent_summary in page.get("agentSummaries", []):
                    agent_id = agent_summary.get("agentId", "N/A")
                    agent_name = agent_summary.get("agentName", "N/A")

                    # --- DRAFT working configuration ---
                    row = evaluate_draft(agent_summary, region, account_id)
                    total_checked += 1
                    if row["Status"] == "COMPLIANT":
                        compliant += 1
                    elif row["Status"] == "NON_COMPLIANT":
                        non_compliant += 1
                    else:
                        skipped += 1
                    results.append(row)

                    # --- Each published alias (production traffic) ---
                    try:
                        alias_paginator = client.get_paginator("list_agent_aliases")
                        for alias_page in alias_paginator.paginate(agentId=agent_id):
                            for alias in alias_page.get("agentAliasSummaries", []):
                                arow = evaluate_alias(client, agent_id, agent_name, alias, region, account_id)
                                total_checked += 1
                                if arow["Status"] == "COMPLIANT":
                                    compliant += 1
                                elif arow["Status"] == "NON_COMPLIANT":
                                    non_compliant += 1
                                else:
                                    skipped += 1
                                results.append(arow)
                    except ClientError as e:
                        skipped += 1
                        results.append({
                            "Region": region, "ResourceType": "Agent-Alias", "ResourceId": agent_name,
                            "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
                        })
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "ResourceType": "Agent", "ResourceId": "N/A",
                "ResourceArn": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e)
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"bedrock_agent_guardrail_{account_id}_{timestamp}.csv"
    fieldnames = ["Account", "Region", "ResourceType", "ResourceId", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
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

    try:
        session = get_session(args.role_arn)
        account_id = get_account_id(session)
    except (NoCredentialsError, ClientError) as e:
        print(f"AUTH FAILED: {classify_error(e)}")
        return

    regions = get_regions(session)
    print(f"\nRegions to Scan: {len(regions)}\n")

    results, total_checked, compliant, non_compliant, skipped = check_control(
        session, account_id, regions
    )

    csv_file = write_csv(results, account_id)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    print("\n" + "=" * 60)
    print(f"CONTROL : {CONTROL_NAME}")
    print(f"ACCOUNT : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()