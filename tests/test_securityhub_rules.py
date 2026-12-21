"""Tests for AWS Security Hub security checks."""

from cloud_iam_auditor.securityhub_rules import evaluate_securityhub_checks


def test_reports_securityhub_not_enabled() -> None:
    findings = evaluate_securityhub_checks(
        {"region": "ap-southeast-1", "hub": None, "standards": []}
    )

    assert [finding.rule_id for finding in findings] == ["SH001"]


def test_reports_no_enabled_standards() -> None:
    findings = evaluate_securityhub_checks(
        {"region": "ap-southeast-1", "hub": {"HubArn": "hub"}, "standards": []}
    )

    assert [finding.rule_id for finding in findings] == ["SH002"]


def test_reports_standard_subscription_not_ready() -> None:
    findings = evaluate_securityhub_checks(
        {
            "region": "ap-southeast-1",
            "hub": {"HubArn": "hub"},
            "standards": [
                {
                    "StandardsArn": "standard-arn",
                    "StandardsStatus": "INCOMPLETE",
                    "StandardsStatusReason": "setup pending",
                }
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["SH003"]
    assert findings[0].evidence["subscription_status"] == "INCOMPLETE"


def test_ready_standard_subscription_has_no_findings() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "hub": {"HubArn": "hub"},
        "standards": [{"StandardsArn": "standard-arn", "StandardsStatus": "READY"}],
    }

    assert evaluate_securityhub_checks(inventory) == []
