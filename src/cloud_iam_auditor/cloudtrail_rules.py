"""Security checks for AWS CloudTrail configuration."""

from __future__ import annotations

from typing import Any

from cloud_iam_auditor.models import Finding, Severity


def evaluate_cloudtrail_checks(inventory: dict[str, Any]) -> list[Finding]:
    """Evaluate trail coverage, logging state, and log-file validation."""
    findings: list[Finding] = []
    region = inventory.get("region", "unknown region")
    trails = inventory.get("trails", [])

    if not trails:
        findings.append(
            Finding(
                rule_id="CT001",
                title="No CloudTrail trail is visible in the audited region",
                severity=Severity.HIGH,
                resource=f"AWS CloudTrail region: {region}",
                description=(
                    "No CloudTrail trails were returned for the selected region. "
                    "This check is regional and does not prove that trails are absent "
                    "from every AWS region."
                ),
                evidence={"region": region, "trail_count": 0},
                remediation=(
                    "Configure an appropriately protected CloudTrail trail. "
                    "For broader coverage, use a multi-region trail and verify its "
                    "logging destination and access controls."
                ),
            )
        )
        return findings

    multi_region_trails = [
        record
        for record in trails
        if record.get("trail", {}).get("IsMultiRegionTrail") is True
    ]
    if not multi_region_trails:
        findings.append(
            Finding(
                rule_id="CT002",
                title="No multi-region CloudTrail trail is visible",
                severity=Severity.HIGH,
                resource=f"AWS CloudTrail region: {region}",
                description=(
                    "The trails visible in the selected region are not configured "
                    "as multi-region trails. Activity in other regions may not be "
                    "covered by these trails."
                ),
                evidence={
                    "region": region,
                    "trail_count": len(trails),
                    "multi_region_trail_count": 0,
                },
                remediation=(
                    "Configure a multi-region trail in the account and verify that "
                    "it records the event types required by your security policy."
                ),
            )
        )

    for record in trails:
        trail = record.get("trail", {})
        status = record.get("status", {})
        name = trail.get("Name") or trail.get("TrailARN") or "unknown trail"
        resource = f"CloudTrail: {name}"

        if status.get("IsLogging") is not True:
            findings.append(
                Finding(
                    rule_id="CT003",
                    title="CloudTrail logging is not enabled",
                    severity=Severity.HIGH,
                    resource=resource,
                    description=(
                        "CloudTrail reports that this trail is not currently "
                        "recording events."
                    ),
                    evidence={"is_logging": status.get("IsLogging", False)},
                    remediation=(
                        "Enable logging for the trail and confirm that log delivery "
                        "to its configured destination is healthy."
                    ),
                )
            )

        if trail.get("LogFileValidationEnabled") is not True:
            findings.append(
                Finding(
                    rule_id="CT004",
                    title="CloudTrail log file validation is disabled",
                    severity=Severity.MEDIUM,
                    resource=resource,
                    description=(
                        "Log file integrity validation is not enabled for this trail, "
                        "reducing the ability to detect changes to delivered log files."
                    ),
                    evidence={
                        "log_file_validation_enabled": trail.get(
                            "LogFileValidationEnabled", False
                        )
                    },
                    remediation=(
                        "Enable log file validation and periodically verify digest "
                        "files according to your logging retention process."
                    ),
                )
            )

    return findings


__all__ = ["evaluate_cloudtrail_checks"]
