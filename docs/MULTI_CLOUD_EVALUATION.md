# Multi-cloud provider evaluation

**Status:** Evaluation complete; implementation intentionally deferred until the AWS baseline changes are merged and released.

## Executive recommendation

Keep AWS as the first supported provider and preserve the current read-only behavior. Build a provider-neutral core only when adding the first non-AWS adapter, then add Google Cloud and Microsoft Azure as independent optional integrations.

Recommended implementation order:

1. **Google Cloud** — start with Cloud Asset Inventory for IAM policy discovery at project, folder, or organization scope.
2. **Microsoft Azure** — add Microsoft Entra directory-role visibility and Azure Resource Manager role-assignment auditing as separate inventory domains.
3. Revisit feature parity only after each provider has stable collection, rule semantics, tests, and documented permission sets.

This order is based on the fit of each provider's documented inventory APIs to the current project, not on a claim that one cloud is inherently more secure or easier to secure.

## Why the project should not force a shared IAM model too early

AWS IAM, Google Cloud IAM, and Microsoft Entra ID / Azure RBAC do not expose identical authorization models.

- AWS has IAM users, groups, roles, identity policies, trust policies, permission boundaries, and organization-level controls.
- Google Cloud uses principals, roles, policy bindings, conditions, and inherited policies across organization, folder, and project scopes.
- Azure separates Microsoft Entra directory roles and app-role assignments from Azure Resource Manager role assignments over management groups, subscriptions, resource groups, and resources.

A common finding format is useful. A common collector or a false promise of one-to-one rule parity is not. Keep provider-specific collectors and rules, and normalize only the output and shared reporting behavior.

## Provider assessment

### Google Cloud

**Recommended first non-AWS adapter.**

Primary inventory source: [Cloud Asset Inventory `searchAllIamPolicies`](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies).

- Supports policy discovery at project, folder, and organization scope.
- Requires the caller to have `cloudasset.assets.searchAllIamPolicies` on the requested scope.
- Supports query filtering and pagination.
- Cloud Asset Inventory is designed for asset metadata inventory and security audits, not as a real-time authorization decision engine.
- Effective-policy views have documented limitations; for example, the documented effective-policy retrieval does not cover deny policies, principal access boundary policies, GKE RBAC, or Cloud Storage ACLs.

Potential initial checks:

- Broad primitive roles such as Owner and Editor assigned to human principals.
- External principals in IAM policy bindings.
- Service-account key usage and age, using metadata APIs only.
- Public or cross-project access signals where the source API provides enough evidence.

Do not claim complete effective-permission analysis from policy search alone. Preserve condition expressions and inherited-scope context as evidence rather than stripping them.

References:
- [Cloud Asset Inventory overview](https://docs.cloud.google.com/asset-inventory/docs/asset-inventory-overview)
- [Search all IAM policies API](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies)
- [Effective IAM policy limitations](https://docs.cloud.google.com/asset-inventory/docs/view-effective-policies)

### Microsoft Azure

**Recommended second non-AWS adapter.**

Azure requires two distinct inventory surfaces:

1. **Microsoft Entra ID** for directory roles, app-role assignments, identity lifecycle, and directory audit events.
2. **Azure Resource Manager** for Azure RBAC role assignments and role definitions across resource scopes.

Relevant Microsoft Graph v1.0 endpoints include:
- [List app-role assignments granted to a user](https://learn.microsoft.com/en-us/graph/api/user-list-approleassignments?view=graph-rest-1.0)
- [List directory audit events](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0)

Potential initial checks:

- Privileged Entra directory-role assignments.
- Service principals and app-role assignments with broad application permissions.
- Azure RBAC assignments at management-group, subscription, resource-group, and resource scopes.
- External guest identities and risky cross-tenant assignments where supported by the authorized APIs.
- Audit visibility and security-posture signals as a later phase.

Use stable Microsoft Graph v1.0 APIs for the first implementation. Do not build production checks on Graph beta endpoints. Treat Graph directory permissions and Azure Resource Manager permissions as separate least-privilege permission sets; one does not automatically grant the other.

References:
- [Microsoft Graph app-role assignments](https://learn.microsoft.com/en-us/graph/api/user-list-approleassignments?view=graph-rest-1.0)
- [Microsoft Graph directory audits](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0)

### AWS baseline

AWS remains the reference implementation. Its current checks are useful but are not a complete AWS security assessment. Keep AWS-specific behavior and permissions explicit, including regional coverage, IAM policy interpretation limits, and service-specific blind spots.

References:
- [AWS IAM security audit guidelines](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-audit-guide.html)
- [AWS IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)

## Proposed architecture

When the first non-AWS provider is implemented:

- Keep `Finding`, severity normalization, JSON/CSV/SARIF renderers, CLI exit codes, and common test helpers in the shared core.
- Introduce a small provider adapter contract for authentication context, inventory collection, and provider-specific rule evaluation.
- Keep each provider's SDK dependencies in optional extras (for example, `[gcp]` and `[azure]`) so AWS-only users do not install every cloud SDK.
- Add a stable `provider` field and provider-specific resource scope to findings before introducing cross-cloud results. Preserve existing AWS rule IDs for compatibility.
- Keep policy documents, conditions, principals, and scope metadata intact in evidence.
- Use the provider SDK's standard credential chain. Never accept secrets as CLI arguments, write tokens to disk, or log credential material.
- Keep all checks read-only. Any remediation suggestions remain explanatory text; automatic remediation is out of scope.
- Test collectors with mocked API responses and add optional live integration tests that require an explicitly configured test account.

Suggested package layout:

~~~text
src/cloud_iam_auditor/
  core/
    models.py
    reports.py
  providers/
    aws/
    gcp/
    azure/
~~~

The current AWS package should not be moved solely for aesthetic reasons. Introduce this structure alongside the first provider adapter, with compatibility imports and tests, rather than performing a large no-feature refactor.

## Delivery gates

A provider is not considered supported until it has:

- A documented list of required APIs and least-privilege permissions.
- Explicit organization / tenant / project / subscription / region scope.
- Read-only collectors with pagination and error handling.
- Provider-specific rules with evidence and conservative handling of conditions.
- Mocked tests for empty, partial, paginated, and permission-denied responses.
- JSON, CSV, SARIF, and terminal report coverage.
- Clear documentation of what the provider checks do not prove.
- A successful CI matrix and a manual smoke test against an authorized sandbox account.

## Out of scope for the first multi-cloud releases

- Cross-cloud effective-permission simulation.
- Automatic remediation or policy changes.
- Credential secret retrieval or validation.
- Claims of complete compliance with CIS, NIST, ISO, or other frameworks without a separately mapped and validated control set.
- Feature parity between providers where their APIs or security models do not support equivalent checks.

The project should prefer accurate, explainable findings over a larger but misleading rule count.
