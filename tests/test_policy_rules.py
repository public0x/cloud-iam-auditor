"""Tests for broad IAM identity-policy checks."""

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.policy_rules import evaluate_policy_checks


def policy(document: dict | str) -> dict:
    return {
        "principal_type": "user",
        "principal_name": "alice",
        "policy_name": "example",
        "document": document,
    }


def test_detects_full_administrator_policy() -> None:
    findings = evaluate_policy_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                            "Sid": "AdminAccess",
                        }
                    }
                )
            ]
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM002"
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].evidence["statement_sid"] == "AdminAccess"


def test_detects_service_wildcard_on_all_resources() -> None:
    findings = evaluate_policy_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": ["s3:*", "ec2:Describe*"],
                                "Resource": "*",
                            }
                        ]
                    }
                )
            ]
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM006"
    assert findings[0].severity is Severity.HIGH


def test_ignores_deny_and_scoped_resources() -> None:
    findings = evaluate_policy_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": [
                            {"Effect": "Deny", "Action": "*", "Resource": "*"},
                            {
                                "Effect": "Allow",
                                "Action": "*",
                                "Resource": "arn:aws:s3:::bucket",
                            },
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "*",
                            },
                        ]
                    }
                )
            ]
        }
    )
    assert findings == []


def test_skips_conditional_and_notaction_statements() -> None:
    findings = evaluate_policy_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "*",
                                "Resource": "*",
                                "Condition": {
                                    "Bool": {"aws:MultiFactorAuthPresent": "true"}
                                },
                            },
                            {
                                "Effect": "Allow",
                                "NotAction": "iam:DeleteUser",
                                "Resource": "*",
                            },
                            {
                                "Effect": "Allow",
                                "Action": "*",
                                "NotResource": "arn:example",
                            },
                        ]
                    }
                )
            ]
        }
    )
    assert findings == []


def test_accepts_json_string_and_ignores_malformed_document() -> None:
    good = policy(
        '{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}'
    )
    bad = policy("not-json")
    findings = evaluate_policy_checks({"policy_documents": [good, bad]})
    assert [finding.rule_id for finding in findings] == ["IAM006"]
