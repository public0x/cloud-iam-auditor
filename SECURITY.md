# Security Policy

## Authorized use

Cloud IAM Auditor is intended for defensive security reviews of AWS accounts that you own or are explicitly authorized to assess.

## Design constraints

- The auditor must use read-only AWS API operations.
- It must not create, modify, or delete cloud resources, users, roles, policies, or credentials.
- It must not attempt privilege escalation, exploitation, or credential validation.
- Credentials must be supplied through standard AWS credential providers, never hard-coded or pasted into reports.
- Findings should avoid exposing secrets or unnecessary personal data.

## Reporting a vulnerability

Please do not publish sensitive vulnerability details in a public issue. Contact the repository maintainer privately through GitHub's available security reporting channel, if enabled, or request a private contact route before sharing details.
