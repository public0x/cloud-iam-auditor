# Cloud IAM Auditor

A read-only AWS Identity and Access Management (IAM) security auditing tool written in Python.

Cloud IAM Auditor identifies potentially risky IAM configurations and provides remediation guidance without changing the audited AWS account.

> Project status: Early development. Current checks cover root-account MFA, IAM-user MFA, active access-key age/usage, broad identity-policy permissions, account password policy, role trust policies, and selected privilege-management risks, root-user credential posture, regional CloudTrail configuration, regional GuardDuty detector coverage, regional AWS Config recording posture, regional Security Hub standards coverage, and regional IAM Access Analyzer external-access findings. It is not a complete AWS security assessment.

## Current checks

| Rule ID | Check | Severity |
| --- | --- | --- |
| IAM001 | Root account MFA is not enabled | Critical |
| IAM002 | Identity policy grants administrator-level permissions | Critical |
| IAM003 | Active access key older than 90 days | Medium |
| IAM004 | Active access key unused for over 90 days or never used | Medium |
| IAM005 | IAM user has no MFA device | High |
| IAM006 | Identity policy uses wildcard actions on all resources | High |
| IAM007 | Account password policy is absent or weak | High |
| IAM008 | Role trust policy allows any principal without a condition | High |
| IAM009 | Broad IAM policy modification permissions on all resources | High |
| IAM010 | iam:PassRole is allowed on all resources | High |
| IAM011 | Root account has access keys | Critical |
| IAM012 | Root account has signing certificates | High |
| IAM013 | IAM console password unused for over 90 days or no recorded use | Medium |
| CT001 | No CloudTrail trail is visible in the audited region | High |
| CT002 | No multi-region CloudTrail trail is visible | High |
| CT003 | CloudTrail logging is not enabled | High |
| CT004 | CloudTrail log file validation is disabled | Medium |
| GD001 | No GuardDuty detector is configured in the audited region | High |
| GD002 | GuardDuty detector is not enabled | High |
| CFG001 | No AWS Config configuration recorder is present | High |
| CFG002 | AWS Config recorder is not recording | High |
| CFG003 | No AWS Config delivery channel is configured | High |
| SH001 | AWS Security Hub is not enabled in the audited region | High |
| SH002 | No Security Hub security standards are subscribed | High |
| SH003 | Security Hub standard subscription is not ready | High |
| AA001 | No IAM Access Analyzer is configured in the audited region | High |
| AA002 | Active external-access finding reported by Access Analyzer | Medium / High |

Policy analysis covers identity policies attached to IAM users, groups, and roles, including inline policies and default versions of attached managed policies. Checks focus on unconditional Allow statements. Statements with Condition, NotAction, or NotResource are skipped rather than interpreted approximately.

IAM002 identifies Action "*" with Resource "*". IAM006 identifies wildcard action patterns combined with Resource "*", excluding IAM002. IAM007 checks for a configured policy, a minimum length of 14 characters, all four character categories, and prevention of reuse of at least 24 previous passwords. It does not recommend forced periodic rotation by default. IAM008 flags wildcard principals in unconditional Allow statements; trust policies with conditions are skipped for conservative analysis. IAM009 flags unconditional wildcard-resource statements that match selected policy-version or identity-policy modification actions. IAM010 flags unconditional iam:PassRole on Resource '*'. IAM011 reports root-user access keys using the account summary. IAM012 reports root-user signing certificates using the account summary; review their necessity and remove obsolete credentials. IAM013 checks IAM users with console login profiles and flags passwords unused for over 90 days, or older profiles with no recorded password-use timestamp. It reads login-profile metadata only and never retrieves password material. The 90-day threshold is a review heuristic, not a universal policy. CloudTrail checks inspect trails visible in the selected region, including shadow trails, and review multi-region coverage, logging state, and log-file validation. GuardDuty checks inspect detector presence and enabled state in the selected region only; they do not inspect findings, protection plans, organization-wide delegated administration, or coverage in other regions. AWS Config checks inspect configuration recorder presence, active recording status, and delivery-channel presence in the selected region only; they do not evaluate resource coverage, delivery destination policies, aggregators, conformance packs, or organization-wide configuration. Security Hub checks inspect hub enablement and enabled standards subscription status in the selected region only; they do not inspect individual control findings, control parameters, cross-region aggregation, or organization-wide delegated administration. IAM Access Analyzer checks inspect analyzers and active ExternalAccess findings in the selected region only. Public findings are marked High and other external-access findings Medium; findings are review signals, not proof that access is unintended. The tool does not create analyzers or inspect unused-access findings. They do not inspect event selectors, S3 bucket policies, KMS key policies, or prove that all required event types are being recorded. When no region is configured in the AWS session and no --region is supplied, the regional CloudTrail, GuardDuty, AWS Config, Security Hub, and IAM Access Analyzer checks default to us-east-1. These checks do not prove an exploitable privilege-escalation path and do not model service-specific role-passing constraints or all IAM authorization semantics. These are review signals, not a full simulation of effective AWS permissions. Permission boundaries, session policies, service control policies, resource policies, and explicit denies can change effective access.

A missing API permission causes the audit to fail with an AWS error; it is not silently treated as a clean result.

## Requirements and installation

- Python 3.10 or newer
- An AWS account you own or are explicitly authorized to assess
- AWS credentials configured through the standard AWS credential provider chain

~~~bash
git clone https://github.com/public0x/cloud-iam-auditor.git
cd cloud-iam-auditor
python -m venv .venv
~~~

Activate the virtual environment, then install:

~~~bash
# Windows PowerShell
.venv\Scripts\Activate.ps1
python -m pip install -e .
~~~

~~~bash
# Linux / macOS
source .venv/bin/activate
python -m pip install -e .
~~~

Never paste access keys into the application or commit credentials to the repository.

## Configure and run

~~~bash
aws configure --profile security-audit
aws sts get-caller-identity --profile security-audit
cloud-iam-auditor --profile security-audit
cloud-iam-auditor --profile security-audit --format json
cloud-iam-auditor --profile security-audit --format csv
cloud-iam-auditor --profile security-audit --format sarif
cloud-iam-auditor --profile security-audit --all-regions --format json
~~~

Optional region override: `--region ap-southeast-1`. Use `--all-regions` to discover and audit every enabled region in the current AWS partition. Region discovery excludes regions that are not opted in. IAM account-level checks run once; CloudTrail, GuardDuty, AWS Config, Security Hub, and Access Analyzer checks run in each discovered region. The all-region mode requires `ec2:DescribeRegions`.

Exit code 0 means no currently implemented checks reported findings, 1 means findings are present, and 2 means the audit could not complete. A zero exit code does not mean the account is fully secure.

## Report formats

The CLI supports terminal text (default), JSON, CSV, and SARIF 2.1.0 output. JSON includes account identity and the selected region for each regional service check. CSV emits one row per finding with evidence encoded as JSON. SARIF is suitable for ingestion by compatible security and code-scanning platforms. The legacy `--json` flag remains available as an alias for `--format json`.

~~~bash
cloud-iam-auditor --profile security-audit --format text
cloud-iam-auditor --profile security-audit --format json > audit.json
cloud-iam-auditor --profile security-audit --format csv > audit.csv
cloud-iam-auditor --profile security-audit --format sarif > audit.sarif
~~~

## Read-only AWS permissions

| Service | Actions | Purpose |
| --- | --- | --- |
| EC2 | ec2:DescribeRegions | Discover enabled AWS regions for `--all-regions` |
| STS | sts:GetCallerIdentity | Identify account and caller |
| IAM | iam:GetAccountSummary, iam:ListUsers, iam:ListMFADevices | Root MFA and user MFA checks |
| IAM | iam:GetAccountPasswordPolicy | Account password policy settings |
| IAM | iam:GetLoginProfile | Check whether an IAM user has a console login profile and inspect its creation metadata |
| IAM | iam:GetRole | Role trust policy documents |
| IAM | iam:ListAccessKeys, iam:GetAccessKeyLastUsed | Access-key metadata |
| IAM | iam:ListGroups, iam:ListRoles | Enumerate groups and roles |
| IAM | iam:ListAttachedUserPolicies, iam:ListUserPolicies | Enumerate user policies |
| IAM | iam:ListAttachedGroupPolicies, iam:ListGroupPolicies | Enumerate group policies |
| IAM | iam:ListAttachedRolePolicies, iam:ListRolePolicies | Enumerate role policies |
| IAM | iam:GetUserPolicy, iam:GetGroupPolicy, iam:GetRolePolicy | Read inline policy documents |
| IAM | iam:GetPolicy, iam:GetPolicyVersion | Read attached managed policy documents |
| CloudTrail | cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus | Inspect trails and logging status in the selected region |
| GuardDuty | guardduty:ListDetectors, guardduty:GetDetector | Inspect detector presence and enabled state in the selected region |
| AWS Config | config:DescribeConfigurationRecorders, config:DescribeConfigurationRecorderStatus, config:DescribeDeliveryChannels | Inspect recorder, recording status, and delivery-channel presence in the selected region |
| Security Hub | securityhub:DescribeHub, securityhub:GetEnabledStandards | Inspect hub enablement and standards subscription status in the selected region |
| IAM Access Analyzer | access-analyzer:ListAnalyzers, access-analyzer:ListFindings | Inspect analyzer presence and active external-access findings in the selected region |

No create, update, attach, detach, delete, or remediation actions are used. The tool does not attempt exploitation, privilege escalation, or credential validation.

## Building a release

Build distributions locally with:

~~~bash
python -m pip install --upgrade build twine
python -m build
python -m twine check dist/*
~~~

Pushing a version tag such as `v0.1.0` triggers the release workflow. It builds and validates the source distribution and wheel, then creates a **draft** GitHub Release with both files attached. Review the draft and publish it manually. The workflow does not publish to PyPI.

## Development and tests

~~~bash
python -m pip install -e ".[dev]"
pytest
ruff check .
~~~

Tests use mocked AWS responses and do not require live AWS credentials.

## Roadmap

- [x] Project structure, finding schema, CLI, and CI
- [x] AWS caller identity and IAM inventory
- [x] Root MFA and IAM-user MFA checks
- [x] Terminal and JSON reports
- [x] Administrator-level and wildcard identity-policy analysis
- [x] Access-key age and last-used analysis
- [x] Password policy and role trust-policy checks
- [x] Regional CloudTrail trail, logging, and log-file validation checks
- [x] Regional GuardDuty detector presence and enabled-state checks
- [x] Regional AWS Config recorder, recording-status, and delivery-channel checks
- [x] Regional Security Hub enablement and standards subscription checks
- [x] Regional IAM Access Analyzer external-access findings
- [x] Additional report formats (JSON, CSV, SARIF 2.1.0)
- [x] Release packaging and draft GitHub releases
- [x] Evaluate Google Cloud and Microsoft Azure; implementation is a separate follow-on phase ([evaluation](docs/MULTI_CLOUD_EVALUATION.md))

## Safety

Only run the auditor against AWS accounts you own or are explicitly authorized to assess. Findings are informational guidance; validate them against your environment before making changes. The tool never performs automatic remediation.
