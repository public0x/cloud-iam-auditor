"""Conservative checks for broad AWS IAM identity-policy permissions."""

from __future__ import annotations

import json
from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _document(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def evaluate_policy_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Flag unconditional Allow statements with broad action and resource scope."""
    findings: list[Finding] = []
    for policy in inventory.get("policy_documents", []):
        document = _document(policy.get("document"))
        if not document:
            continue
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            continue

        for statement in statements:
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            if any(
                key in statement for key in ("Condition", "NotAction", "NotResource")
            ):
                continue

            actions = _as_list(statement.get("Action"))
            resources = _as_list(statement.get("Resource"))
            if not actions or "*" not in resources:
                continue

            is_admin = "*" in actions
            if not is_admin and not any("*" in action for action in actions):
                continue

            principal_type = policy.get("principal_type", "unknown")
            principal_name = policy.get("principal_name", "unknown")
            policy_name = policy.get("policy_name", "unnamed policy")
            resource = (
                f"IAM {principal_type}: {principal_name} / policy: {policy_name}"
            )

            if is_admin:
                findings.append(
                    Finding(
                        rule_id="IAM002",
                        title="Identity policy grants administrator-level permissions",
                        severity=Severity.CRITICAL,
                        resource=resource,
                        description=(
                            "An unconditional Allow statement grants Action '*' on "
                            "Resource '*'. This is effectively unrestricted identity-policy "
                            "access, subject to permission boundaries, session policies, "
                            "service control policies, and explicit denies."
                        ),
                        evidence={
                            "effect": "Allow",
                            "action": actions,
                            "resource": resources,
                            "statement_sid": statement.get("Sid"),
                        },
                        remediation=(
                            "Replace full administrator access with task-specific actions "
                            "and resources. Review whether the principal genuinely requires "
                            "broad administrative access."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="IAM006",
                        title="Identity policy uses wildcard actions on all resources",
                        severity=Severity.HIGH,
                        resource=resource,
                        description=(
                            "An unconditional Allow statement combines wildcard action "
                            "patterns with Resource '*'. This can grant broad access across "
                            "services or resources."
                        ),
                        evidence={
                            "effect": "Allow",
                            "action": actions,
                            "resource": resources,
                            "statement_sid": statement.get("Sid"),
                        },
                        remediation=(
                            "Narrow wildcard action patterns to the specific API operations "
                            "required and scope resources with supported ARN constraints."
                        ),
                    )
                )
    return findings


__all__ = ["evaluate_policy_checks"]
