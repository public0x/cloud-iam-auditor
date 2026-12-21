# Cloud IAM Auditor

A read-only AWS Identity and Access Management (IAM) security auditing tool written in Python.

Cloud IAM Auditor is a learning-focused security engineering project that identifies potentially risky IAM configurations, explains why each finding matters, and provides practical remediation guidance without changing the audited AWS account.

> **Project status:** Early development. The current milestone checks root-account MFA, IAM-user MFA, and active IAM access-key age/usage. It is not a complete AWS security assessment.

## Current checks

| Rule ID | Check | Severity |
| --- | --- | --- |
| IAM001 | Root account MFA is not enabled | Critical |
| IAM003 | Active access key older than 90 days | Medium |
| IAM004 | Active access key unused for over 90 days or never used | Medium |
| IAM005 | IAM user has no MFA device | High |

Checks are added incrementally. Findings are based only on data returned by the read-only APIs used in this release. A missing API permission causes the audit to fail with an AWS error; it is not silently treated as a clean result.

## Requirements

- Python 3.10 or newer
- An AWS account you own or are explicitly authorized to assess
- AWS credentials configured through the standard AWS credential provider chain (AWS CLI profile, environment-based role, or attached role)

Never paste access keys into the application or commit credentials to the repository.

## Installation

Clone the repository and install it in editable mode:

```bash
git clone https://github.com/public0x/cloud-iam-auditor.git
cd cloud-iam-auditor
python -m venv .venv
```

Activate the virtual environment, then install:

```bash
# Windows PowerShell
.venv\Scripts\Activate.ps1
python -m pip install -e .
```

```bash
# Linux / macOS
source .venv/bin/activate
python -m pip install -e .
```

## Configure AWS credentials

Use an existing AWS CLI profile or an attached role. For example:

```bash
aws configure --profile security-audit
aws sts get-caller-identity --profile security-audit
```

The auditor does not collect or store credential values. It uses Boto3's standard credential resolution.

## Run an audit

```bash
cloud-iam-auditor --profile security-audit
```

Or use the Python module entry point:

```bash
python -m cloud_iam_auditor --profile security-audit
```

Generate JSON output:

```bash
cloud-iam-auditor --profile security-audit --json
```

Optional AWS region override:

```bash
cloud-iam-auditor --profile security-audit --region ap-southeast-1
```

The CLI returns exit code `0` when no implemented checks report findings, `1` when findings are present, and `2` when the audit cannot complete. A zero exit code does **not** mean the account is fully secure; it means only that the currently implemented checks did not report findings.

## Read-only IAM permissions

The current checks require these read-only actions:

| Service | Action | Purpose |
| --- | --- | --- |
| STS | `sts:GetCallerIdentity` | Identify the AWS account and caller |
| IAM | `iam:GetAccountSummary` | Read root-account MFA status |
| IAM | `iam:ListUsers` | Enumerate IAM users |
| IAM | `iam:ListMFADevices` | Check MFA devices for each user |
| IAM | `iam:ListAccessKeys` | Enumerate access keys for each user |
| IAM | `iam:GetAccessKeyLastUsed` | Read last-used metadata for active access keys |

No create, update, attach, detach, delete, or remediation actions are used. The tool does not attempt exploitation, privilege escalation, or credential validation.

## Development and tests

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

Tests use mocked AWS responses and do not require an AWS account or live credentials.

## Roadmap

- [x] Project structure, finding schema, CLI foundation, and CI
- [x] AWS caller identity and initial read-only IAM collection
- [x] Root MFA and IAM-user MFA checks
- [x] Initial terminal and JSON reports
- [ ] Administrator-level access and wildcard policy analysis
- [x] Access-key age and last-used analysis
- [ ] Password policy and role trust-policy checks
- [ ] Additional report formats and release packaging
- [ ] Evaluate other cloud providers after the AWS foundation is reliable

## Safety and authorization

Only run the auditor against AWS accounts you own or are explicitly authorized to assess. Review the required IAM permissions before use. Findings are informational security guidance; validate them against your environment before making changes. The tool never performs automatic remediation.
