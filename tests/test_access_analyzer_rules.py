"""Tests for IAM Access Analyzer security checks."""

from cloud_iam_auditor.access_analyzer_rules import evaluate_access_analyzer_checks


def test_reports_missing_analyzer() -> None:
    findings = evaluate_access_analyzer_checks(
        {"region": "ap-southeast-1", "analyzers": [], "findings": []}
    )
    assert [finding.rule_id for finding in findings] == ["AA001"]


def test_reports_active_external_and_public_findings() -> None:
    findings = evaluate_access_analyzer_checks(
        {
            "region": "ap-southeast-1",
            "analyzers": [{"arn": "analyzer-arn"}],
            "findings": [
                {
                    "id": "external-1",
                    "resource": {"arn": "arn:aws:s3:::example"},
                    "resourceType": "AWS::S3::Bucket",
                    "principal": {"AWS": "123456789012"},
                    "action": ["s3:GetObject"],
                    "isPublic": False,
                    "status": "ACTIVE",
                },
                {
                    "id": "public-1",
                    "resource": {"arn": "arn:aws:s3:::public-example"},
                    "isPublic": True,
                    "status": "ACTIVE",
                },
            ],
        }
    )

    assert [finding.rule_id for finding in findings] == ["AA002", "AA002"]
    assert [finding.severity.value for finding in findings] == ["MEDIUM", "HIGH"]
    assert findings[1].evidence["is_public"] is True


def test_no_findings_when_analyzer_has_no_active_external_access() -> None:
    assert (
        evaluate_access_analyzer_checks(
            {"region": "ap-southeast-1", "analyzers": [{"arn": "a"}], "findings": []}
        )
        == []
    )
