"""Tests for read-only IAM identity-policy collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.aws_collector import collect_iam_policy_inventory


def test_collects_inline_and_managed_policies_for_users_groups_and_roles() -> None:
    iam = MagicMock()
    data = {
        "list_users": {"Users": [{"UserName": "alice"}]},
        "list_groups": {"Groups": [{"GroupName": "developers"}]},
        "list_roles": {"Roles": [{"RoleName": "app-role"}]},
        "list_attached_user_policies": {
            "AttachedPolicies": [
                {
                    "PolicyName": "SharedRead",
                    "PolicyArn": "arn:aws:iam::123456789012:policy/SharedRead",
                }
            ]
        },
        "list_user_policies": {"PolicyNames": ["InlineUser"]},
        "list_attached_group_policies": {"AttachedPolicies": []},
        "list_group_policies": {"PolicyNames": ["InlineGroup"]},
        "list_attached_role_policies": {"AttachedPolicies": []},
        "list_role_policies": {"PolicyNames": []},
    }

    def paginator(operation: str) -> MagicMock:
        result = MagicMock()
        result.paginate.return_value = [data[operation]]
        return result

    iam.get_paginator.side_effect = paginator
    iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v3"}}
    managed_doc = {
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
        ]
    }
    iam.get_policy_version.return_value = {"PolicyVersion": {"Document": managed_doc}}
    iam.get_user_policy.return_value = {"PolicyDocument": {"Statement": []}}
    iam.get_group_policy.return_value = {"PolicyDocument": {"Statement": []}}

    records = collect_iam_policy_inventory(iam)

    assert [
        (record["principal_type"], record["policy_name"]) for record in records
    ] == [
        ("user", "SharedRead"),
        ("user", "InlineUser"),
        ("group", "InlineGroup"),
    ]
    assert records[0]["document"] == managed_doc
    assert records[1]["document"] == {"Statement": []}
    iam.get_policy.assert_called_once_with(
        PolicyArn="arn:aws:iam::123456789012:policy/SharedRead"
    )
    iam.get_policy_version.assert_called_once_with(
        PolicyArn="arn:aws:iam::123456789012:policy/SharedRead",
        VersionId="v3",
    )
