"""Tests for normalized finding models."""

import pytest

from cloud_iam_auditor.models import Finding, Severity


def test_finding_serializes_severity_as_string() -> None:
    finding = Finding(
        rule_id="IAM006",
        title="Wildcard permissions",
        severity=Severity.HIGH,
        resource="arn:aws:iam::123456789012:policy/example",
        description="The policy grants broad permissions.",
        evidence={"actions": ["*"], "resources": ["*"]},
        remediation="Scope actions and resources to the minimum required.",
    )

    result = finding.to_dict()

    assert result["rule_id"] == "IAM006"
    assert result["severity"] == "HIGH"
    assert result["evidence"]["actions"] == ["*"]


def test_finding_rejects_empty_rule_id() -> None:
    with pytest.raises(ValueError, match="rule_id"):
        Finding(
            rule_id=" ",
            title="Example",
            severity=Severity.LOW,
            resource="example",
            description="Example finding",
        )


def test_finding_rejects_empty_title() -> None:
    with pytest.raises(ValueError, match="title"):
        Finding(
            rule_id="IAM001",
            title="",
            severity=Severity.LOW,
            resource="example",
            description="Example finding",
        )
