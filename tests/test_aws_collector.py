"""Tests for read-only AWS inventory collection."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

from cloud_iam_auditor.aws_collector import collect_iam_inventory


def test_collects_identity_summary_users_mfa_and_access_keys() -> None:
    session = MagicMock()
    sts = MagicMock()
    iam = MagicMock()
    session.client.side_effect = lambda name: {"sts": sts, "iam": iam}[name]

    sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/auditor",
    }
    iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}

    def paginator(operation: str) -> MagicMock:
        result = MagicMock()
        if operation == "list_users":
            result.paginate.return_value = [{"Users": [{"UserName": "alice"}]}]
        elif operation == "list_mfa_devices":
            result.paginate.return_value = [
                {"MFADevices": [{"SerialNumber": "arn:aws:iam::123456789012:mfa/alice"}]}
            ]
        elif operation == "list_access_keys":
            result.paginate.return_value = [
                {
                    "AccessKeyMetadata": [
                        {
                            "UserName": "alice",
                            "AccessKeyId": "AKIAEXAMPLE1234",
                            "Status": "Active",
                            "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
                        }
                    ]
                }
            ]
        elif operation in (
            "list_groups", "list_roles", "list_attached_user_policies",
            "list_user_policies", "list_attached_group_policies",
            "list_group_policies", "list_attached_role_policies",
            "list_role_policies",
        ):
            result.paginate.return_value = [
                {"AttachedPolicies": [], "PolicyNames": [], "Groups": [], "Roles": []}
            ]
        else:
            raise AssertionError(f"Unexpected operation: {operation}")
        return result

    iam.get_paginator.side_effect = paginator
    iam.get_login_profile.return_value = {\n        "LoginProfile": {\n            "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),\n            "PasswordResetRequired": False,\n        }\n    }\n    iam.get_access_key_last_used.return_value = {
        "AccessKeyLastUsed": {"LastUsedDate": datetime(2026, 1, 1, tzinfo=timezone.utc)}
    }

    inventory = collect_iam_inventory(session)

    assert inventory["account_id"] == "123456789012"
    assert inventory["account_summary"]["AccountMFAEnabled"] == 1
    assert inventory["users"] == [{"UserName": "alice"}]
    assert len(inventory["user_mfa_devices"]["alice"]) == 1\n    assert inventory["user_login_profiles"]["alice"]["PasswordResetRequired"] is False\n    iam.get_login_profile.assert_called_once_with(UserName="alice")
    assert inventory["user_access_keys"]["alice"][0]["LastUsed"] == datetime(
        2026, 1, 1, tzinfo=timezone.utc
    )
    iam.get_access_key_last_used.assert_called_once_with(AccessKeyId="AKIAEXAMPLE1234")
    assert session.client.call_count == 2


def test_does_not_request_last_used_for_inactive_keys() -> None:
    session = MagicMock()
    sts = MagicMock()
    iam = MagicMock()
    session.client.side_effect = lambda name: {"sts": sts, "iam": iam}[name]
    sts.get_caller_identity.return_value = {"Account": "123456789012", "Arn": "arn:example"}
    iam.get_account_summary.return_value = {"SummaryMap": {}}
    iam.get_login_profile.return_value = {}

    def paginator(operation: str) -> MagicMock:
        result = MagicMock()
        if operation == "list_users":
            result.paginate.return_value = [{"Users": [{"UserName": "alice"}]}]
        elif operation == "list_mfa_devices":
            result.paginate.return_value = [{"MFADevices": []}]
        elif operation == "list_access_keys":
            result.paginate.return_value = [
                {
                    "AccessKeyMetadata": [
                        {
                            "UserName": "alice",
                            "AccessKeyId": "AKIAINACTIVE1234",
                            "Status": "Inactive",
                        }
                    ]
                }
            ]
        elif operation in (
            "list_groups", "list_roles", "list_attached_user_policies",
            "list_user_policies", "list_attached_group_policies",
            "list_group_policies", "list_attached_role_policies",
            "list_role_policies",
        ):
            result.paginate.return_value = [
                {"AttachedPolicies": [], "PolicyNames": [], "Groups": [], "Roles": []}
            ]
        return result

    iam.get_paginator.side_effect = paginator
    inventory = collect_iam_inventory(session)

    assert inventory["user_access_keys"]["alice"][0]["Status"] == "Inactive"
    iam.get_access_key_last_used.assert_not_called()
