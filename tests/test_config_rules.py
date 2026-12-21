"""Tests for AWS Config security checks."""

from cloud_iam_auditor.config_rules import evaluate_config_checks


def test_reports_missing_recorder_and_delivery_channel() -> None:
    findings = evaluate_config_checks(
        {
            "region": "ap-southeast-1",
            "recorders": [],
            "recorder_statuses": [],
            "delivery_channels": [],
        }
    )

    assert [finding.rule_id for finding in findings] == ["CFG001", "CFG003"]


def test_reports_recorder_that_is_not_recording() -> None:
    findings = evaluate_config_checks(
        {
            "region": "ap-southeast-1",
            "recorders": [{"name": "default"}],
            "recorder_statuses": [{"name": "default", "recording": False}],
            "delivery_channels": [{"name": "default"}],
        }
    )

    assert [finding.rule_id for finding in findings] == ["CFG002"]
    assert findings[0].evidence["recording"] is False


def test_missing_recorder_status_is_not_treated_as_healthy() -> None:
    findings = evaluate_config_checks(
        {
            "region": "ap-southeast-1",
            "recorders": [{"name": "default"}],
            "recorder_statuses": [],
            "delivery_channels": [{"name": "default"}],
        }
    )

    assert [finding.rule_id for finding in findings] == ["CFG002"]
    assert findings[0].evidence["recording"] is None


def test_complete_config_recording_has_no_findings() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "recorders": [{"name": "default"}],
        "recorder_statuses": [{"name": "default", "recording": True}],
        "delivery_channels": [{"name": "default"}],
    }

    assert evaluate_config_checks(inventory) == []
