"""Tests for root account credential posture checks."""

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.rules import evaluate_identity_checks


def test_reports_root_access_keys_as_critical() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {
                "AccountMFAEnabled": 1,
                "AccountAccessKeysPresent": 1,
            },
            "users": [],
            "user_mfa_devices": {},
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM011"
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].evidence["root_access_keys_present"] == 1


def test_reports_root_signing_certificates() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {
                "AccountMFAEnabled": 1,
                "AccountAccessKeysPresent": 0,
                "AccountSigningCertificatesPresent": 1,
            },
            "users": [],
            "user_mfa_devices": {},
        }
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM012"
    assert findings[0].severity is Severity.HIGH


def test_does_not_flag_absent_or_zero_root_credential_counts() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {
                "AccountMFAEnabled": 1,
                "AccountAccessKeysPresent": 0,
                "AccountSigningCertificatesPresent": 0,
            },
            "users": [],
            "user_mfa_devices": {},
        }
    )
    assert findings == []
