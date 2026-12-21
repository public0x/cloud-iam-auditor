"""Security checks for AWS Config recording coverage."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_config_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Evaluate recorder presence, recording state, and delivery-channel presence."""
    region = inventory.get("region", "unknown region")
    recorders = inventory.get("recorders", [])
    statuses = inventory.get("recorder_statuses", [])
    delivery_channels = inventory.get("delivery_channels", [])
    findings: list[Finding] = []

    if not recorders:
        findings.append(
            Finding(
                rule_id="CFG001",
                title="No AWS Config configuration recorder is present",
                severity=Severity.HIGH,
                resource=f"AWS Config region: {region}",
                description=(
                    "No configuration recorder was returned for the selected "
                    "region, so configuration changes may not be recorded there."
                ),
                evidence={"region": region, "recorder_count": 0},
                remediation=(
                    "Configure an AWS Config recorder and select the resource types "
                    "and recording frequency required by your compliance policy."
                ),
            )
        )
    else:
        status_by_name = {
            status.get("name"): status
            for status in statuses
            if status.get("name")
        }
        for recorder in recorders:
            name = recorder.get("name", "unknown recorder")
            status = status_by_name.get(name)
            if status is None or status.get("recording") is not True:
                findings.append(
                    Finding(
                        rule_id="CFG002",
                        title="AWS Config recorder is not recording",
                        severity=Severity.HIGH,
                        resource=f"AWS Config recorder: {name}",
                        description=(
                            "AWS Config does not report this recorder as actively "
                            "recording configuration changes."
                        ),
                        evidence={
                            "region": region,
                            "recorder_name": name,
                            "recording": (
                                status.get("recording") if status is not None else None
                            ),
                            "last_status": (
                                status.get("lastStatus") if status is not None else None
                            ),
                        },
                        remediation=(
                            "Investigate the recorder status and start recording "
                            "after confirming the intended resource coverage."
                        ),
                    )
                )

    if not delivery_channels:
        findings.append(
            Finding(
                rule_id="CFG003",
                title="No AWS Config delivery channel is configured",
                severity=Severity.HIGH,
                resource=f"AWS Config region: {region}",
                description=(
                    "No delivery channel was returned for the selected region. "
                    "Configuration snapshots and history may not be delivered."
                ),
                evidence={"region": region, "delivery_channel_count": 0},
                remediation=(
                    "Configure a delivery channel with an appropriately secured "
                    "destination and verify its delivery settings."
                ),
            )
        )

    return findings


__all__ = ["evaluate_config_checks"]
