"""Tests for IAM identity and access-key checks."""

from datetime import datetime, timedelta, timezone

from cloud_iam_auditor.models import Severity
from cloud_iam_auditor.rules import evaluate_identity_checks

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def test_reports_root_without_mfa() -> None:
    findings = evaluate_identity_checks(
        {"account_summary": {"AccountMFAEnabled": 0}, "users": [], "user_mfa_devices": {}},
        now=NOW,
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
        },
        now=NOW,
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
        },
        now=NOW,
    )
    assert findings == []


def test_missing_account_summary_field_is_not_assumed_to_be_disabled() -> None:
    findings = evaluate_identity_checks(
        {"account_summary": {}, "users": [], "user_mfa_devices": {}},
        now=NOW,
    )
    assert findings == []


def test_reports_old_active_key_and_key_unused_over_90_days() -> None:
    findings = evaluate_identity_checks(
        {
            "account_summary": {"AccountMFAEnabled": 1},
            "users": [{"UserName": "alice"}],
            "user_mfa_devices": {"alice": [{"SerialNumber": "arn:example:mfa/alice"}]},
            "user_access_keys": {
                "alice": [
                    {
                        "AccessKeyId": "AKIAEXAMPLE1234",
                        "Status": "Active",
                        "CreateDate": NOW - timedelta(days=150),
                        "LastUsed": NOW - timedelta(days=120),
                    }
                ]
            },
        },
        now=NOW,
    )
    assert [finding.rule_id for finding in findings] == ["IAM003", "IAM004"]
    assert all(finding.severity is Severity.MEDIUM for finding in findings)
    assert all("1234" in finding.resource for finding in findings)


def test_never_used_key_is_reported_only_after_age_threshold() -> None:
    findings = evaluate_identity_checks(
        {
            "users": [],
            "user_access_keys": {
                "alice": [
                    {
                        "AccessKeyId": "AKIAEXAMPLE5678",
                        "Status": "Active",
                        "CreateDate": NOW - timedelta(days=100),
                        "LastUsed": None,
                    }
                ]
            },
        },
        now=NOW,
    )
    assert len(findings) == 2
    assert {finding.rule_id for finding in findings} == {"IAM003", "IAM004"}


def test_recent_or_inactive_keys_are_not_flagged() -> None:
    findings = evaluate_identity_checks(
        {
            "users": [],
            "user_access_keys": {
                "alice": [
                    {
                        "AccessKeyId": "AKIARECENT1234",
                        "Status": "Active",
                        "CreateDate": NOW - timedelta(days=30),
                        "LastUsed": NOW - timedelta(days=5),
                    },
                    {
                        "AccessKeyId": "AKIAINACTIVE5678",
                        "Status": "Inactive",
                        "CreateDate": NOW - timedelta(days=500),
                        "LastUsed": NOW - timedelta(days=400),
                    },
                ]
            },
        },
        now=NOW,
    )
    assert findings == []



def test_reports_console_password_unused_for_more_than_90_days() -> None:
    findings = evaluate_identity_checks(
        {
            "users": [
                {
                    "UserName": "alice",
                    "PasswordLastUsed": NOW - timedelta(days=120),
                }
            ],
            "user_mfa_devices": {"alice": [{"SerialNumber": "mfa-alice"}]},
            "user_login_profiles": {
                "alice": {
                    "CreateDate": NOW - timedelta(days=300),
                    "PasswordResetRequired": False,
                }
            },
        },
        now=NOW,
    )

    assert [finding.rule_id for finding in findings] == ["IAM013"]
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].evidence["days_since_password_last_used"] == 120


def test_reports_old_console_password_profile_with_no_recorded_use() -> None:
    findings = evaluate_identity_checks(
        {
            "users": [{"UserName": "alice"}],
            "user_mfa_devices": {"alice": [{"SerialNumber": "mfa-alice"}]},
            "user_login_profiles": {
                "alice": {
                    "CreateDate": NOW - timedelta(days=120),
                    "PasswordResetRequired": True,
                }
            },
        },
        now=NOW,
    )

    assert [finding.rule_id for finding in findings] == ["IAM013"]
    assert findings[0].evidence["password_profile_age_days"] == 120
    assert findings[0].evidence["password_last_used"] is None


def test_does_not_report_recent_console_password_or_user_without_profile() -> None:
    findings = evaluate_identity_checks(
        {
            "users": [
                {"UserName": "alice", "PasswordLastUsed": NOW - timedelta(days=10)},
                {"UserName": "bob"},
            ],
            "user_mfa_devices": {
                "alice": [{"SerialNumber": "mfa-alice"}],
                "bob": [{"SerialNumber": "mfa-bob"}],
            },
            "user_login_profiles": {
                "alice": {"CreateDate": NOW - timedelta(days=200)},
            },
        },
        now=NOW,
    )

    assert findings == []
