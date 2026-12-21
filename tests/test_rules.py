"""Tests for initial IAM identity checks."""

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.rules import evaluate_identity_checks


def test_reports_root_without_mfa() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {"AccountMFAEnabled": 0},
            "users": [],
            "user_mfa_devices": {},
        }
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM001"
    assert findings[0].severity is Severity.CRITICAL


def test_reports_users_without_mfa() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {"AccountMFAEnabled": 1},
            "users": [{"UserName": "alice"}, {"UserName": "bob"}],
            "user_mfa_devices": {"alice": [{"SerialNumber": "arn:example:mfa/alice"}], "bob": []},
        }
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "IAM005"
    assert findings[0].resource == "IAM user: bob"


def test_no_findings_when_mfa_is_enabled() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {"AccountMFAEnabled": 1},
            "users": [{"UserName": "alice"}],
            "user_mfa_devices": {"alice": [{"SerialNumber": "arn:example:mfa/alice"}]},
        }
    )

    assert findings == []


def test_missing_account_summary_field_is_not_assumed_to_be_disabled() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {},
            "users": [],
            "user_mfa_devices": {},
        }
    )

    assert findings == []
