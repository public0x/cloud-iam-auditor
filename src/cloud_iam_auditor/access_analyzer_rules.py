"""Security checks for AWS IAM Access Analyzer."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_access_analyzer_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Report missing analyzers and active external-access findings."""
    region = inventory.get("region", "unknown region")
    analyzers = inventory.get("analyzers", [])
    findings = inventory.get("findings", [])
    results: list[Finding] = []

    if not analyzers:
        results.append(
            Finding(
                rule_id="AA001",
                title="No IAM Access Analyzer is configured in the audited region",
                severity=Severity.HIGH,
                resource=f"IAM Access Analyzer region: {region}",
                description=(
                    "No Access Analyzer was returned for the selected region. "
                    "External-access analysis may therefore be unavailable there."
                ),
                evidence={"region": region, "analyzer_count": 0},
                remediation=(
                    "Create an appropriately scoped Access Analyzer after reviewing "
                    "account, organization, and delegated-administrator requirements."
                ),
            )
        )
        return results

    for item in findings:
        resource = item.get("resource", {})
        resource_arn = resource.get("arn", "unknown resource")
        is_public = bool(item.get("isPublic", False))
        results.append(
            Finding(
                rule_id="AA002",
                title=(
                    "Resource has an active public-access finding"
                    if is_public
                    else "Resource has an active external-access finding"
                ),
                severity=Severity.HIGH if is_public else Severity.MEDIUM,
                resource=resource_arn,
                description=(
                    "IAM Access Analyzer reports active external access for this resource. "
                    "The finding is a review signal; validate intended sharing and the "
                    "resource policy before changing access."
                ),
                evidence={
                    "finding_id": item.get("id"),
                    "resource_type": item.get("resourceType"),
                    "principal": item.get("principal"),
                    "action": item.get("action"),
                    "is_public": is_public,
                    "status": item.get("status"),
                    "analyzer_arn": item.get("analyzedAt"),
                },
                remediation=(
                    "Review the finding in IAM Access Analyzer and confirm whether the "
                    "external principal or public access is required. Restrict access "
                    "only after validating application and business dependencies."
                ),
            )
        )

    return results


__all__ = ["evaluate_access_analyzer_checks"]
