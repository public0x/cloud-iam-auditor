"""Tests for read-only password and role trust-policy collection."""

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from cloud_iam_auditor.aws_collector import (
    _collect_password_policy,
    collect_role_trust_policies,
)


def test_collects_role_trust_policy_documents() -> None:
    iam = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Roles": [{"RoleName": "app-role", "Arn": "arn:aws:iam::123:role/app-role"}]}
    ]
    iam.get_paginator.return_value = paginator
    trust_document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.get_role.return_value = {
        "Role": {
            "RoleName": "app-role",
            "Arn": "arn:aws:iam::123:role/app-role",
            "AssumeRolePolicyDocument": trust_document,
        }
    }

    records = collect_role_trust_policies(iam)

    assert records == [
        {
            "role_name": "app-role",
            "arn": "arn:aws:iam::123:role/app-role",
            "document": trust_document,
        }
    ]
    iam.get_role.assert_called_once_with(RoleName="app-role")


def test_collects_account_password_policy() -> None:
    iam = MagicMock()
    policy = {"MinimumPasswordLength": 14}
    iam.get_account_password_policy.return_value = {"PasswordPolicy": policy}

    assert _collect_password_policy(iam) == policy


def test_missing_password_policy_is_returned_as_none() -> None:
    iam = MagicMock()
    iam.get_account_password_policy.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity", "Message": "No password policy"}},
        "GetAccountPasswordPolicy",
    )

    assert _collect_password_policy(iam) is None


def test_unexpected_password_policy_error_is_not_suppressed() -> None:
    iam = MagicMock()
    iam.get_account_password_policy.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Not authorized"}},
        "GetAccountPasswordPolicy",
    )

    with pytest.raises(ClientError):
        _collect_password_policy(iam)
