"""Conservative checks for identity policies with privilege-management capabilities."""

from __future__ import annotations

import fnmatch
import json
from typing import Any

from cloud_iam_auditor.models import Finding, Severity

POLICY_MODIFICATION_ACTIONS = (
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:PutUserPolicy",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
)
PASS_ROLE_ACTION = "iam:PassRole"


def _document(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def _as_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _matches_action(action_patterns: list[str], target: str) -> bool:
    target = target.lower()
    return any(
        fnmatch.fnmatchcase(target, pattern.lower())
        for pattern in action_patterns
    )


def evaluate_privilege_escalation_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Flag broad, unconditional policy-management and PassRole permissions.

    These checks are indicators for manual review, not proof of an exploitable
    privilege-escalation path or a simulation of effective AWS permissions.
    """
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

            actions = _as_strings(statement.get("Action"))
            resources = _as_strings(statement.get("Resource"))
            if not actions or "*" not in resources:
                continue

            principal_type = policy.get("principal_type", "unknown")
            principal_name = policy.get("principal_name", "unknown")
            policy_name = policy.get("policy_name", "unnamed policy")
            resource = f"IAM {principal_type}: {principal_name} / policy: {policy_name}"
            evidence = {
                "effect": "Allow",
                "action": actions,
                "resource": resources,
                "statement_sid": statement.get("Sid"),
            }

            matched_policy_actions = [
                action
                for action in POLICY_MODIFICATION_ACTIONS
                if _matches_action(actions, action)
            ]
            if matched_policy_actions:
                findings.append(
                    Finding(
                        rule_id="IAM009",
                        title="Broad IAM policy modification permissions",
                        severity=Severity.HIGH,
                        resource=resource,
                        description=(
                            "An unconditional Allow statement grants policy-version or "
                            "identity-policy attachment/modification actions on Resource '*'. "
                            "A principal with these permissions may be able to change "
                            "permissions available to IAM identities."
                        ),
                        evidence={
                            **evidence,
                            "matched_actions": matched_policy_actions,
                        },
                        remediation=(
                            "Restrict policy-management actions to the specific IAM "
                            "policies and principals that must be administered. Separate "
                            "policy administration from ordinary workload permissions."
                        ),
                    )
                )

            if _matches_action(actions, PASS_ROLE_ACTION):
                findings.append(
                    Finding(
                        rule_id="IAM010",
                        title="iam:PassRole is allowed on all resources",
                        severity=Severity.HIGH,
                        resource=resource,
                        description=(
                            "An unconditional Allow statement permits iam:PassRole on "
                            "Resource '*'. Depending on the service and its configuration, "
                            "this may let a principal pass roles beyond the intended scope."
                        ),
                        evidence={
                            **evidence,
                            "matched_actions": [PASS_ROLE_ACTION],
                        },
                        remediation=(
                            "Scope iam:PassRole to the exact role ARNs required. Where "
                            "appropriate, use iam:PassedToService conditions and review "
                            "the permissions of each role that can be passed."
                        ),
                    )
                )

    return findings


__all__ = ["evaluate_privilege_escalation_checks"]
