"""Tests for read-only AWS Config inventory collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.config_collector import collect_config_inventory


def test_collects_recorders_status_and_delivery_channels() -> None:
    session = MagicMock()
    session.region_name = "ap-southeast-1"
    client = MagicMock()
    session.client.return_value = client
    client.describe_configuration_recorders.return_value = {
        "ConfigurationRecorders": [{"name": "default"}]
    }
    client.describe_configuration_recorder_status.return_value = {
        "ConfigurationRecordersStatus": [{"name": "default", "recording": True}]
    }
    client.describe_delivery_channels.return_value = {
        "DeliveryChannels": [{"name": "default"}]
    }

    inventory = collect_config_inventory(session)

    assert inventory == {
        "region": "ap-southeast-1",
        "recorders": [{"name": "default"}],
        "recorder_statuses": [{"name": "default", "recording": True}],
        "delivery_channels": [{"name": "default"}],
    }
    session.client.assert_called_once_with("config", region_name="ap-southeast-1")
    client.describe_configuration_recorder_status.assert_called_once_with(
        ConfigurationRecorderNames=["default"]
    )


def test_skips_status_request_when_no_recorders_and_uses_region_fallback() -> None:
    session = MagicMock()
    session.region_name = None
    client = MagicMock()
    session.client.return_value = client
    client.describe_configuration_recorders.return_value = {
        "ConfigurationRecorders": []
    }
    client.describe_delivery_channels.return_value = {"DeliveryChannels": []}

    inventory = collect_config_inventory(session)

    assert inventory["region"] == "us-east-1"
    assert inventory["recorders"] == []
    assert inventory["recorder_statuses"] == []
    assert inventory["delivery_channels"] == []
    client.describe_configuration_recorder_status.assert_not_called()
