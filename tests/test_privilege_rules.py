"""Tests for broad IAM privilege-management permission checks."""

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.privilege_rules import evaluate_privilege_escalation_checks


def policy(document: dict | str) -> dict:
    return {
        "principal_type": "user",
        "principal_name": "operator",
        "policy_name": "deployment-policy",
        "document": document,
    }


def test_detects_policy_modification_actions_on_all_resources() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": {
                            "Sid": "ManagePolicies",
                            "Effect": "Allow",
                            "Action": [
                                "iam:CreatePolicyVersion",
                                "iam:AttachRolePolicy",
                            ],
                            "Resource": "*",
                        }
                    }
                )
            ]
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM009"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].evidence["matched_actions"] == [
        "iam:CreatePolicyVersion",
        "iam:AttachRolePolicy",
    ]


def test_detects_wildcard_action_pattern_for_policy_modification() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "iam:Put*",
                            "Resource": "*",
                        }
                    }
                )
            ]
        }
    )
    assert [finding.rule_id for finding in findings] == ["IAM009"]


def test_detects_pass_role_on_all_resources() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "Resource": "*",
                        }
                    }
                )
            ]
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM010"
    assert findings[0].evidence["matched_actions"] == ["iam:PassRole"]


def test_detects_both_risks_in_full_wildcard_statement() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    }
                )
            ]
        }
    )
    assert {finding.rule_id for finding in findings} == {"IAM009", "IAM010"}


def test_skips_deny_condition_and_notaction_statements() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Action": "iam:PassRole",
                                "Resource": "*",
                            },
                            {
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": "*",
                                "Condition": {
                                    "StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}
                                },
                            },
                            {
                                "Effect": "Allow",
                                "NotAction": "iam:DeleteUser",
                                "Resource": "*",
                            },
                        ]
                    }
                )
            ]
        }
    )
    assert findings == []


def test_ignores_scoped_resources_and_unrelated_actions() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": "arn:aws:iam::123456789012:role/app-role",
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


def test_accepts_json_string_document() -> None:
    findings = evaluate_privilege_escalation_checks(
        {
            "policy_documents": [
                policy(
                    '{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}'
                )
            ]
        }
    )
    assert [finding.rule_id for finding in findings] == ["IAM010"]


def test_ignores_malformed_policy_document() -> None:
    assert evaluate_privilege_escalation_checks(
        {"policy_documents": [policy("not-json")]}
    ) == []
