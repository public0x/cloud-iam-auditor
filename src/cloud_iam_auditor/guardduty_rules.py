"""Security checks for Amazon GuardDuty detector coverage."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_guardduty_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Evaluate detector presence and enabled state in the audited region."""
    region = inventory.get("region", "unknown region")
    detectors = inventory.get("detectors", [])
    findings: list[Finding] = []

    if not detectors:
        return [
            Finding(
                rule_id="GD001",
                title="No GuardDuty detector is configured in the audited region",
                severity=Severity.HIGH,
                resource=f"AWS GuardDuty region: {region}",
                description=(
                    "No GuardDuty detector was returned for the selected region. "
                    "This regional check does not establish detector coverage in "
                    "other AWS regions or through an organization administrator."
                ),
                evidence={"region": region, "detector_count": 0},
                remediation=(
                    "Enable GuardDuty in the region or verify that the account is "
                    "covered by an authorized delegated GuardDuty administrator."
                ),
            )
        ]

    for detector in detectors:
        detector_id = detector.get("detector_id", "unknown detector")
        status = detector.get("Status", "UNKNOWN")
        if status != "ENABLED":
            findings.append(
                Finding(
                    rule_id="GD002",
                    title="GuardDuty detector is not enabled",
                    severity=Severity.HIGH,
                    resource=f"GuardDuty detector: {detector_id}",
                    description=(
                        "The detector exists in the audited region but its status "
                        "is not ENABLED."
                    ),
                    evidence={"region": region, "detector_id": detector_id, "status": status},
                    remediation=(
                        "Enable the detector after confirming the account's "
                        "GuardDuty ownership and monitoring requirements."
                    ),
                )
            )

    return findings


__all__ = ["evaluate_guardduty_checks"]
