# AWS Network Firewall Compliance Scripts

A suite of Python audit scripts that evaluate AWS Network Firewall controls across all enabled regions in an AWS account. Each script follows a consistent framework: multi-region scanning, structured CLI output, CSV reporting, and clean error handling.

---

## Scripts

| Script | Control |
|--------|---------|
| `networkfirewall_logging_enabled.py` | Network Firewall has logging enabled |
| `networkfirewall_multi_az.py` | Network Firewall is deployed across multiple Availability Zones |
| `networkfirewall_policy_default_action_full_packets.py` | Network Firewall policy default stateless action for full packets is drop or forward |
| `networkfirewall_policy_default_action_fragmented_packets.py` | Network Firewall policy drops or forwards fragmented packets by default |
| `networkfirewall_policy_rule_group_associated.py` | Network Firewall policy has at least one rule group associated |
| `networkfirewall_deletion_protection.py` | Network Firewall has deletion protection enabled |
| `networkfirewall_in_all_vpc.py` | VPC has Network Firewall enabled |

---

## Requirements

- Python 3.8+
- AWS credentials configured (environment variables, `~/.aws/credentials`, or IAM role)

Install dependencies:

```bash
pip install boto3 tqdm
```

---

## Usage

### Run with default credentials

```bash
python networkfirewall_logging_enabled.py
```

### Run with an IAM Role (cross-account)

```bash
python networkfirewall_logging_enabled.py -R arn:aws:iam::123456789012:role/AuditRole
```

The `-R` / `--role-arn` flag is supported by every script in this suite.

---

## Output

### CLI Summary

Every script prints a structured summary on completion:

```
======================================================
  CONTROL       : Network Firewall has logging enabled
  ACCOUNT       : 123456789012
  TOTAL CHECKED : 12
  COMPLIANT     : 10
  NON-COMPLIANT : 2
  SKIPPED       : 0
  OVERALL       : NON_COMPLIANT
  CSV GENERATED : networkfirewall_logging_enabled_123456789012.csv
======================================================
```

### CSV Report

Each script generates a CSV file named `<script_name>_<account_id>.csv` in the current working directory.

CSV columns:

| Column | Description |
|--------|-------------|
| `Account` | AWS Account ID |
| `Region` | AWS region where the resource was found |
| `ResourceId` | Firewall name, policy name, or VPC ID |
| `ResourceArn` | Full ARN of the resource |
| `Status` | `COMPLIANT`, `NON_COMPLIANT`, or `SKIPPED` |
| `Evidence` | Human-readable explanation of the finding |

---

## Status Definitions

| Status | Meaning |
|--------|---------|
| `COMPLIANT` | Resource satisfies the control requirement |
| `NON_COMPLIANT` | Resource violates the control requirement |
| `SKIPPED` | Resource could not be evaluated (access denied, API error, resource deleted mid-scan) |

---

## IAM Permissions Required

The following IAM permissions are needed to run all scripts:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "network-firewall:ListFirewalls",
        "network-firewall:DescribeFirewall",
        "network-firewall:DescribeLoggingConfiguration",
        "network-firewall:ListFirewallPolicies",
        "network-firewall:DescribeFirewallPolicy",
        "ec2:DescribeRegions",
        "ec2:DescribeVpcs",
        "sts:GetCallerIdentity",
        "sts:AssumeRole"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Script Framework

All scripts follow the same internal structure:

```
AUTH          → Session creation, role assumption, account ID
REGIONS       → Enumerate all opted-in AWS regions
HELPERS       → Shared utility functions (_err_code, _skip, paginators)
CONTROL LOGIC → Resource enumeration, evaluation, counter tracking
CSV           → Write findings to CSV
MAIN          → Argument parsing, banner, summary output
```

---

## Error Handling

- Region-level failures (client init, list API errors) mark the entire region as skipped without stopping the scan.
- Resource-level failures distinguish between `AccessDeniedException`, `ResourceNotFoundException`, and generic API errors.
- No single failure crashes the script — all other regions and resources continue to be evaluated.
- Raw exception messages are never written to CSV; all evidence strings are human-readable.