# Cloud IAM Auditor

A read-only AWS Identity and Access Management (IAM) security auditing tool written in Python.

Cloud IAM Auditor is being developed as a learning-focused security engineering project. Its goal is to identify potentially risky IAM configurations, explain why each finding matters, and provide practical remediation guidance without changing the audited AWS account.

> **Project status:** Early development. Detection coverage, AWS API permissions, and output formats are not yet complete. Do not use this project as a substitute for a professional cloud security assessment.

## Design principles

- **Read-only by design:** the auditor must never create, update, or delete AWS resources or IAM policies.
- **Least privilege:** document the exact read-only AWS API actions required for each audit.
- **No credential handling:** use the standard AWS credential provider chain (for example, an AWS CLI profile or an attached role). Never ask users to paste access keys into the tool.
- **Explainable findings:** every finding should include a stable rule ID, severity, affected resource, evidence, rationale, and remediation guidance.
- **Test without an AWS account:** use mocked AWS API responses for unit tests and CI.
- **No automatic remediation:** the tool reports findings; the account owner decides and performs any changes.

## Planned initial checks

| Rule ID | Check | Risk |
| --- | --- | --- |
| IAM001 | Root account MFA status | Root account without MFA |
| IAM002 | Administrator-level access | Excessive privileges |
| IAM003 | Long-lived access keys | Keys that may need rotation |
| IAM004 | Inactive access keys | Unused credentials |
| IAM005 | IAM users without MFA | Weak authentication posture |
| IAM006 | Wildcard policy permissions | Overly broad access |
| IAM007 | Password policy weaknesses | Weak console password requirements |
| IAM008 | Broad role trust policies | Unintended role assumption |

Rules will be implemented and documented incrementally. A check may be reported as unsupported or unavailable when the current credentials do not permit the required read-only API call.

## Planned architecture

```text
AWS account
    |
    v
Boto3 read-only collector
    |
    v
Normalized IAM inventory
    |
    v
Rule engine
    |
    v
Finding model
    |
    +----> Terminal report
    |
    +----> JSON report
```

## Development roadmap

1. Establish project structure, configuration, and finding schema.
2. Implement AWS identity verification and read-only IAM collection.
3. Add focused detection rules with mocked unit tests.
4. Add terminal and JSON reporting.
5. Add CI, security checks, documentation, and release packaging.
6. Evaluate optional support for additional cloud providers only after the AWS foundation is reliable.

## Safety and authorization

Only run the auditor against AWS accounts you own or are explicitly authorized to assess. Review the required IAM permissions before use. The tool is intended to use read-only API operations; it must not attempt exploitation, privilege escalation, credential validation, or automated remediation.

## Current status

This repository is an early-stage project. Installation instructions and runnable commands will be added after the first implementation milestone.
