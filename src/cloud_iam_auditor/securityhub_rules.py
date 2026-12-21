"""Security checks for AWS Security Hub coverage."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_securityhub_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Evaluate Security Hub enablement and standards subscription status."""
    region = inventory.get("region", "unknown region")
    hub = inventory.get("hub")
    standards = inventory.get("standards", [])
    findings: list[Finding] = []

    if not hub:
        return [
            Finding(
                rule_id="SH001",
                title="AWS Security Hub is not enabled in the audited region",
                severity=Severity.HIGH,
                resource=f"AWS Security Hub region: {region}",
                description=(
                    "Security Hub did not return a hub for the selected region. "
                    "This regional check does not establish coverage in other regions."
                ),
                evidence={"region": region, "hub_enabled": False},
                remediation=(
                    "Enable Security Hub in the region after reviewing delegated "
                    "administrator, standards, and central configuration requirements."
                ),
            )
        ]

    if not standards:
        findings.append(
            Finding(
                rule_id="SH002",
                title="No Security Hub security standards are subscribed",
                severity=Severity.HIGH,
                resource=f"AWS Security Hub region: {region}",
                description=(
                    "Security Hub is enabled, but no enabled standards subscriptions "
                    "were returned for the selected region."
                ),
                evidence={"region": region, "standards_subscription_count": 0},
                remediation=(
                    "Enable the security standards appropriate to the account and "
                    "confirm that their controls are configured for the environment."
                ),
            )
        )
        return findings

    for standard in standards:
        status = standard.get("StandardsStatus", "UNKNOWN")
        if status != "READY":
            arn = standard.get("StandardsArn", "unknown standard")
            findings.append(
                Finding(
                    rule_id="SH003",
                    title="Security Hub standard subscription is not ready",
                    severity=Severity.HIGH,
                    resource=f"Security Hub standard: {arn}",
                    description=(
                        "The standards subscription status is not READY. Some "
                        "standard controls may not be available for evaluation."
                    ),
                    evidence={
                        "region": region,
                        "standards_arn": arn,
                        "subscription_status": status,
                        "status_reason": standard.get("StandardsStatusReason"),
                    },
                    remediation=(
                        "Review the subscription status and reason in Security Hub, "
                        "then resolve any setup or permission issue."
                    ),
                )
            )

    return findings


__all__ = ["evaluate_securityhub_checks"]
