"""Tests for read-only Security Hub inventory collection."""

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from cloud_iam_auditor.securityhub_collector import collect_securityhub_inventory


def test_collects_hub_and_paginated_enabled_standards() -> None:
    session = MagicMock()
    session.region_name = "ap-southeast-1"
    client = MagicMock()
    session.client.return_value = client
    client.describe_hub.return_value = {"HubArn": "hub-arn"}
    client.get_enabled_standards.side_effect = [
        {
            "StandardsSubscriptions": [{"StandardsArn": "standard-1"}],
            "NextToken": "page-2",
        },
        {"StandardsSubscriptions": [{"StandardsArn": "standard-2"}]},
    ]

    inventory = collect_securityhub_inventory(session)

    assert inventory == {
        "region": "ap-southeast-1",
        "hub": {"HubArn": "hub-arn"},
        "standards": [
            {"StandardsArn": "standard-1"},
            {"StandardsArn": "standard-2"},
        ],
    }
    client.get_enabled_standards.assert_any_call(NextToken="page-2")


def test_missing_hub_returns_empty_inventory() -> None:
    session = MagicMock()
    session.region_name = None
    client = MagicMock()
    session.client.return_value = client
    client.describe_hub.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "not enabled"}},
        "DescribeHub",
    )

    inventory = collect_securityhub_inventory(session)

    assert inventory == {"region": "us-east-1", "hub": None, "standards": []}
    client.get_enabled_standards.assert_not_called()


def test_unexpected_aws_errors_are_raised() -> None:
    session = MagicMock()
    session.region_name = "us-east-1"
    client = MagicMock()
    session.client.return_value = client
    client.describe_hub.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
        "DescribeHub",
    )

    with pytest.raises(ClientError):
        collect_securityhub_inventory(session)
