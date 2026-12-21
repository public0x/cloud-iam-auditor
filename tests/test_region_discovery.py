"""Tests for AWS region discovery."""

from unittest.mock import MagicMock

from cloud_iam_auditor.region_discovery import discover_enabled_regions


def test_returns_only_enabled_regions_in_sorted_order() -> None:
    session = MagicMock()
    session.region_name = "ap-southeast-1"
    client = MagicMock()
    session.client.return_value = client
    client.describe_regions.return_value = {
        "Regions": [
            {"RegionName": "ap-southeast-2", "OptInStatus": "opted-in"},
            {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
            {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
            {"RegionName": "ap-southeast-1", "OptInStatus": "opt-in-not-required"},
        ]
    }

    result = discover_enabled_regions(session)

    assert result == ["ap-southeast-1", "ap-southeast-2", "us-east-1"]
    session.client.assert_called_once_with("ec2", region_name="ap-southeast-1")
    client.describe_regions.assert_called_once_with(AllRegions=True)


def test_defaults_region_for_discovery_when_session_has_no_region() -> None:
    session = MagicMock()
    session.region_name = None
    session.client.return_value.describe_regions.return_value = {
        "Regions": [{"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"}]
    }

    assert discover_enabled_regions(session) == ["us-east-1"]
    session.client.assert_called_once_with("ec2", region_name="us-east-1")


def test_returns_empty_list_when_no_region_is_enabled() -> None:
    session = MagicMock()
    session.region_name = "us-east-1"
    session.client.return_value.describe_regions.return_value = {
        "Regions": [{"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"}]
    }

    assert discover_enabled_regions(session) == []
