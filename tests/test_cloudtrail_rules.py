"""Tests for CloudTrail security checks."""

from cloud_iam_auditor.cloudtrail_rules import evaluate_cloudtrail_checks


def test_reports_missing_trail_in_audited_region() -> None:
    findings = evaluate_cloudtrail_checks({"region": "ap-southeast-1", "trails": []})

    assert [finding.rule_id for finding in findings] == ["CT001"]
    assert findings[0].evidence["region"] == "ap-southeast-1"


def test_reports_non_multi_region_trail_and_disabled_logging() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "trails": [
            {
                "trail": {
                    "Name": "regional-trail",
                    "IsMultiRegionTrail": False,
                    "LogFileValidationEnabled": False,
                },
                "status": {"IsLogging": False},
            }
        ],
    }

    findings = evaluate_cloudtrail_checks(inventory)

    assert {finding.rule_id for finding in findings} == {"CT002", "CT003", "CT004"}


def test_clean_multi_region_trail_has_no_findings() -> None:
    inventory = {
        "region": "ap-southeast-1",
        "trails": [
            {
                "trail": {
                    "Name": "org-trail",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                },
                "status": {"IsLogging": True},
            }
        ],
    }

    assert evaluate_cloudtrail_checks(inventory) == []
