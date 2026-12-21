"""AWS IAM identity and access-key security rules."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from cloud_iam_auditor.models import Finding, Severity

ACCESS_KEY_AGE_DAYS = 90
ACCESS_KEY_UNUSED_DAYS = 90
CONSOLE_PASSWORD_UNUSED_DAYS = 90


def _age_days(value: datetime, now: datetime) -> int:
    """Return whole elapsed days, normalizing naive AWS/test timestamps to UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return max(0, (now - value).days)


def evaluate_identity_checks(
    inventory: dict[str, Any],
    *,
    now: datetime | None = None,
) -> list[Finding]:
    """Evaluate root credentials, IAM-user MFA, and active access-key posture."""
    findings: list[Finding] = []
    current_time = now or datetime.now(timezone.utc)
    summary = inventory.get("account_summary", {})
    if "AccountMFAEnabled" in summary and int(summary["AccountMFAEnabled"]) == 0:
        findings.append(
            Finding(
                rule_id="IAM001",
                title="Root account MFA is not enabled",
                severity=Severity.CRITICAL,
                resource="AWS account root user",
                description=(
                    "The account summary reports that MFA is not enabled for the "
                    "AWS account root user. The root user has highly privileged access."
                ),
                evidence={"account_mfa_enabled": False},
                remediation=(
                    "Sign in as the root user and enable a supported MFA method. "
                    "Prefer phishing-resistant hardware security keys where practical."
                ),
            )
        )

    if "AccountAccessKeysPresent" in summary and int(summary["AccountAccessKeysPresent"]) > 0:
        findings.append(
            Finding(
                rule_id="IAM011",
                title="Root account has access keys",
                severity=Severity.CRITICAL,
                resource="AWS account root user",
                description=(
                    "The account summary reports one or more access keys associated "
                    "with the root user. Root access keys are long-lived credentials "
                    "with extensive account privileges."
                ),
                evidence={"root_access_keys_present": int(summary["AccountAccessKeysPresent"])},
                remediation=(
                    "Remove root access keys after confirming they are not required. "
                    "Use IAM roles or federated identities for programmatic access."
                ),
            )
        )

    if (
        "AccountSigningCertificatesPresent" in summary
        and int(summary["AccountSigningCertificatesPresent"]) > 0
    ):
        findings.append(
            Finding(
                rule_id="IAM012",
                title="Root account has signing certificates",
                severity=Severity.HIGH,
                resource="AWS account root user",
                description=(
                    "The account summary reports one or more signing certificates "
                    "associated with the root user. Review whether these legacy "
                    "credentials are still needed."
                ),
                evidence={
                    "root_signing_certificates_present": int(
                        summary["AccountSigningCertificatesPresent"]
                    )
                },
                remediation=(
                    "Review root signing certificates and remove any that are no "
                    "longer required through an approved change process."
                ),
            )
        )

    mfa_devices = inventory.get("user_mfa_devices", {})
    for user in inventory.get("users", []):
        username = user.get("UserName", "")
        if username and not mfa_devices.get(username):
            findings.append(
                Finding(
                    rule_id="IAM005",
                    title="IAM user has no MFA device",
                    severity=Severity.HIGH,
                    resource=f"IAM user: {username}",
                    description=(
                        "No MFA devices were returned for this IAM user. "
                        "Password-only or access-key-based access increases account risk."
                    ),
                    evidence={"username": username, "mfa_device_count": 0},
                    remediation=(
                        "Enable MFA for the user where console access is required. "
                        "Prefer federation and temporary credentials over long-lived IAM users."
                    ),
                )
            )

    login_profiles = inventory.get("user_login_profiles", {})
    for user in inventory.get("users", []):
        username = user.get("UserName", "")
        profile = login_profiles.get(username)
        if not username or not profile:
            continue
        password_last_used = user.get("PasswordLastUsed")
        if isinstance(password_last_used, datetime):
            unused_days = _age_days(password_last_used, current_time)
            if unused_days <= CONSOLE_PASSWORD_UNUSED_DAYS:
                continue
            evidence = {
                "days_since_password_last_used": unused_days,
                "password_profile_created": profile["CreateDate"].isoformat()
                if isinstance(profile.get("CreateDate"), datetime)
                else None,
                "password_reset_required": profile.get("PasswordResetRequired", False),
            }
            description = (
                "AWS reports that this IAM user's console password has not been used "
                "for more than 90 days."
            )
        else:
            created = profile.get("CreateDate")
            if not isinstance(created, datetime):
                continue
            age_days = _age_days(created, current_time)
            if age_days <= CONSOLE_PASSWORD_UNUSED_DAYS:
                continue
            evidence = {
                "password_profile_age_days": age_days,
                "password_last_used": None,
                "password_reset_required": profile.get("PasswordResetRequired", False),
            }
            description = (
                "This IAM user has a console password profile older than 90 days, "
                "but AWS has no recorded password-use timestamp."
            )
        findings.append(
            Finding(
                rule_id="IAM013",
                title="IAM console password is unused or has no recorded recent use",
                severity=Severity.MEDIUM,
                resource=f"IAM user: {username}",
                description=description,
                evidence=evidence,
                remediation=(
                    "Confirm whether console access is still required. Prefer federation "
                    "and temporary credentials; otherwise review the account owner and "
                    "rotate or remove the login profile through an approved process."
                ),
            )
        )

    for username, keys in inventory.get("user_access_keys", {}).items():
        for key in keys:
            if key.get("Status") != "Active":
                continue
            created = key.get("CreateDate")
            key_id = key.get("AccessKeyId", "")
            key_suffix = key_id[-4:] if key_id else "unknown"
            resource = f"IAM user: {username} (access key ending {key_suffix})"

            if isinstance(created, datetime):
                age_days = _age_days(created, current_time)
                if age_days > ACCESS_KEY_AGE_DAYS:
                    findings.append(
                        Finding(
                            rule_id="IAM003",
                            title="Active access key is older than 90 days",
                            severity=Severity.MEDIUM,
                            resource=resource,
                            description=(
                                "This active IAM access key is older than the project's "
                                "90-day review threshold. Long-lived credentials increase "
                                "the time available for an exposed key to be abused."
                            ),
                            evidence={"key_age_days": age_days, "status": "Active"},
                            remediation=(
                                "Review whether the key is still required. Prefer short-lived "
                                "role credentials; if rotation is necessary, follow a controlled "
                                "rotation process to avoid service disruption."
                            ),
                        )
                    )

            last_used = key.get("LastUsed")
            if isinstance(last_used, datetime):
                unused_days = _age_days(last_used, current_time)
                if unused_days > ACCESS_KEY_UNUSED_DAYS:
                    findings.append(
                        Finding(
                            rule_id="IAM004",
                            title="Active access key has not been used for over 90 days",
                            severity=Severity.MEDIUM,
                            resource=resource,
                            description=(
                                "AWS reports that this active access key has not been used "
                                "for more than 90 days."
                            ),
                            evidence={"days_since_last_use": unused_days, "status": "Active"},
                            remediation=(
                                "Confirm the key is not required by a workload, then deactivate "
                                "and remove it through your normal change process."
                            ),
                        )
                    )
            elif last_used is None and isinstance(created, datetime):
                age_days = _age_days(created, current_time)
                if age_days > ACCESS_KEY_UNUSED_DAYS:
                    findings.append(
                        Finding(
                            rule_id="IAM004",
                            title="Active access key has never been used",
                            severity=Severity.MEDIUM,
                            resource=resource,
                            description=(
                                "AWS has no recorded last-used timestamp for this active key, "
                                "and the key itself is older than 90 days."
                            ),
                            evidence={"key_age_days": age_days, "last_used": None},
                            remediation=(
                                "Verify that the key is not needed, then deactivate and remove "
                                "it through your normal change process."
                            ),
                        )
                    )

    return findings


__all__ = ["evaluate_identity_checks"]
