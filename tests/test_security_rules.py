"""Tests for account password and IAM role trust policy checks."""

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.security_rules import (
    evaluate_password_policy_checks,
    evaluate_role_trust_policy_checks,
)


def test_flags_missing_password_policy() -> None:
    findings = evaluate_password_policy_checks({"account_password_policy": None})
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM007"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].evidence["policy_configured"] is False


def test_flags_weak_password_policy_settings() -> None:
    findings = evaluate_password_policy_checks(
        {
            "account_password_policy": {
                "MinimumPasswordLength": 8,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": False,
                "RequireNumbers": True,
                "RequireSymbols": False,
                "PasswordReusePrevention": 5,
            }
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM007"
    assert "minimum password length" in findings[0].description.lower()
    assert "password reuse" in findings[0].description.lower()
    assert findings[0].evidence["missing_complexity_requirements"] == [
        "RequireLowercaseCharacters",
        "RequireSymbols",
    ]


def test_accepts_strong_password_policy() -> None:
    findings = evaluate_password_policy_checks(
        {
            "account_password_policy": {
                "MinimumPasswordLength": 14,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
                "RequireNumbers": True,
                "RequireSymbols": True,
                "PasswordReusePrevention": 24,
            }
        }
    )
    assert findings == []


def role_policy(document: dict | str, name: str = "app-role") -> dict:
    return {"role_name": name, "document": document}


def test_flags_unrestricted_wildcard_role_trust() -> None:
    findings = evaluate_role_trust_policy_checks(
        {
            "role_trust_policies": [
                role_policy(
                    {
                        "Statement": {
                            "Sid": "PublicTrust",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sts:AssumeRole",
                        }
                    }
                )
            ]
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM008"
    assert findings[0].severity is Severity.HIGH
    assert findings[0].resource == "IAM role: app-role"
    assert findings[0].evidence["statement_sid"] == "PublicTrust"


def test_flags_wildcard_aws_principal_and_json_document() -> None:
    findings = evaluate_role_trust_policy_checks(
        {
            "role_trust_policies": [
                role_policy(
                    '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},'
                    '"Action":"sts:AssumeRole"}]}'
                )
            ]
        }
    )
    assert [finding.rule_id for finding in findings] == ["IAM008"]


def test_ignores_specific_principals_denies_and_conditioned_wildcards() -> None:
    findings = evaluate_role_trust_policy_checks(
        {
            "role_trust_policies": [
                role_policy(
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                "Action": "sts:AssumeRole",
                            },
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "sts:AssumeRole",
                            },
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "sts:AssumeRole",
                                "Condition": {
                                    "StringEquals": {"aws:PrincipalOrgID": "o-example"}
                                },
                            },
                        ]
                    }
                )
            ]
        }
    )
    assert findings == []


def test_ignores_malformed_trust_document() -> None:
    assert evaluate_role_trust_policy_checks(
        {"role_trust_policies": [role_policy("not-json")]}
    ) == []
