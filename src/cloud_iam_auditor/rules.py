"""Initial AWS IAM identity security rules."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_identity_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Evaluate root-account and IAM-user MFA posture."""
    findings: list[Finding] = []
    summary = inventory.get("account_summary", {})
    if "AccountMFAEnabled" in summary and int(summary["AccountMFAEnabled"]) == 0:
        findings.append(
            Finding(
                rule_id="IAM001",
                title="Root account MFA is not enabled",
                severity=Severity.CRITICAL,
                resource="AWS account root user",
                description=(
                    "The account summary reports that MFA is not enabled for the "
                    "AWS account root user. The root user has highly privileged access."
                ),
                evidence={"account_mfa_enabled": False},
                remediation=(
                    "Sign in as the root user and enable a supported MFA method. "
                    "Prefer phishing-resistant hardware security keys where practical."
                ),
            )
        )

    mfa_devices = inventory.get("user_mfa_devices", {})
    for user in inventory.get("users", []):
        username = user.get("UserName", "")
        if username and not mfa_devices.get(username):
            findings.append(
                Finding(
                    rule_id="IAM005",
                    title="IAM user has no MFA device",
                    severity=Severity.HIGH,
                    resource=f"IAM user: {username}",
                    description=(
                        "No MFA devices were returned for this IAM user. "
                        "Password-only or access-key-based access increases account risk."
                    ),
                    evidence={"username": username, "mfa_device_count": 0},
                    remediation=(
                        "Enable MFA for the user where console access is required. "
                        "Prefer federation and temporary credentials over long-lived IAM users."
                    ),
                )
            )

    return findings


__all__ = ["evaluate_identity_checks"]
