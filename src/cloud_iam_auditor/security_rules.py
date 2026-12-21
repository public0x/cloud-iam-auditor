"""Checks for weak account password policy and broad role trust policies."""

from __future__ import annotations

import json
from typing import Any

from cloud_iam_auditor.models import Finding, Severity

MINIMUM_PASSWORD_LENGTH = 14
MINIMUM_PASSWORD_REUSE_PREVENTION = 24


def _document(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def _contains_wildcard_principal(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() == "*"
    if isinstance(value, list):
        return any(_contains_wildcard_principal(item) for item in value)
    if isinstance(value, dict):
        return any(_contains_wildcard_principal(item) for item in value.values())
    return False


def evaluate_password_policy_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Flag absent or weak account-level IAM password policy settings."""
    policy = inventory.get("account_password_policy")
    weaknesses: list[str] = []
    evidence: dict[str, Any] = {}

    if not isinstance(policy, dict):
        weaknesses.append("No custom account password policy is configured.")
        evidence["policy_configured"] = False
    else:
        evidence["policy_configured"] = True
        minimum_length = policy.get("MinimumPasswordLength", 0)
        evidence["minimum_password_length"] = minimum_length
        if not isinstance(minimum_length, int) or minimum_length < MINIMUM_PASSWORD_LENGTH:
            weaknesses.append(
                f"Minimum password length is below {MINIMUM_PASSWORD_LENGTH} characters."
            )

        complexity_fields = (
            "RequireUppercaseCharacters",
            "RequireLowercaseCharacters",
            "RequireNumbers",
            "RequireSymbols",
        )
        missing_complexity = [
            field for field in complexity_fields if policy.get(field) is not True
        ]
        evidence["missing_complexity_requirements"] = missing_complexity
        if missing_complexity:
            weaknesses.append(
                "The policy does not require all four character categories "
                "(uppercase, lowercase, number, and symbol)."
            )

        reuse = policy.get("PasswordReusePrevention", 0)
        evidence["password_reuse_prevention"] = reuse
        if not isinstance(reuse, int) or reuse < MINIMUM_PASSWORD_REUSE_PREVENTION:
            weaknesses.append(
                "Password reuse prevention is not configured for at least "
                f"{MINIMUM_PASSWORD_REUSE_PREVENTION} previous passwords."
            )

    if not weaknesses:
        return []

    return [
        Finding(
            rule_id="IAM007",
            title="Account password policy is absent or weak",
            severity=Severity.HIGH,
            resource="AWS account IAM password policy",
            description=" ".join(weaknesses),
            evidence=evidence,
            remediation=(
                "Review the account password policy. Use a minimum length of at least "
                f"{MINIMUM_PASSWORD_LENGTH}, require uppercase, lowercase, numeric, and "
                "symbol characters, and prevent reuse of at least "
                f"{MINIMUM_PASSWORD_REUSE_PREVENTION} previous passwords. "
                "Avoid forced periodic password rotation unless there is evidence of compromise."
            ),
        )
    ]


def evaluate_role_trust_policy_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Flag unconditional Allow statements that trust any principal."""
    findings: list[Finding] = []
    for role in inventory.get("role_trust_policies", []):
        document = _document(role.get("document"))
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
            if "Condition" in statement:
                continue
            if not _contains_wildcard_principal(statement.get("Principal")):
                continue

            role_name = role.get("role_name", "unknown")
            findings.append(
                Finding(
                    rule_id="IAM008",
                    title="Role trust policy allows any principal",
                    severity=Severity.HIGH,
                    resource=f"IAM role: {role_name}",
                    description=(
                        "An Allow statement in this role trust policy contains a wildcard "
                        "principal without a condition. This may allow principals outside "
                        "the intended trust boundary to request role assumption, subject "
                        "to the role's other configuration and AWS authorization controls."
                    ),
                    evidence={
                        "effect": "Allow",
                        "principal": statement.get("Principal"),
                        "action": statement.get("Action"),
                        "statement_sid": statement.get("Sid"),
                    },
                    remediation=(
                        "Replace the wildcard principal with the specific AWS account, "
                        "role, service, or federated identity that must assume this role. "
                        "Where appropriate, add restrictive conditions such as an approved "
                        "organization ID or external ID and validate the resulting trust."
                    ),
                )
            )
    return findings


__all__ = [
    "evaluate_password_policy_checks",
    "evaluate_role_trust_policy_checks",
]
