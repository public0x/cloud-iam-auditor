"""Tests for read-only AWS inventory collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.aws_collector import collect_iam_inventory


def test_collects_identity_summary_users_and_mfa_devices() -> None:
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
        else:
            raise AssertionError(f"Unexpected operation: {operation}")
        return result

    iam.get_paginator.side_effect = paginator

    inventory = collect_iam_inventory(session)

    assert inventory["account_id"] == "123456789012"
    assert inventory["account_summary"]["AccountMFAEnabled"] == 1
    assert inventory["users"] == [{"UserName": "alice"}]
    assert len(inventory["user_mfa_devices"]["alice"]) == 1
    assert session.client.call_count == 2
