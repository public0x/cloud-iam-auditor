"""Tests for GuardDuty security checks."""

from cloud_iam_auditor.guardduty_rules import evaluate_guardduty_checks


def test_reports_missing_detector_in_audited_region() -> None:
    findings = evaluate_guardduty_checks({"region": "ap-southeast-1", "detectors": []})

    assert [finding.rule_id for finding in findings] == ["GD001"]
    assert findings[0].evidence["region"] == "ap-southeast-1"


def test_reports_detector_that_is_not_enabled() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "detectors": [{"detector_id": "detector-1", "Status": "DISABLED"}],
    }

    findings = evaluate_guardduty_checks(inventory)

    assert [finding.rule_id for finding in findings] == ["GD002"]
    assert findings[0].evidence["status"] == "DISABLED"


def test_enabled_detector_has_no_findings() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "detectors": [{"detector_id": "detector-1", "Status": "ENABLED"}],
    }

    assert evaluate_guardduty_checks(inventory) == []
