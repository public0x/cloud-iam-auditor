"""Read-only AWS Config inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def collect_config_inventory(
    session: boto3.Session | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Collect configuration recorders, recorder status, and delivery channels."""
    active_session = session or boto3.Session()
    active_region = region or active_session.region_name or "us-east-1"
    client = active_session.client("config", region_name=active_region)

    recorder_response = client.describe_configuration_recorders()
    recorders = recorder_response.get("ConfigurationRecorders", [])
    recorder_statuses: list[dict[str, Any]] = []
    if recorders:
        recorder_names = [
            recorder["name"] for recorder in recorders if recorder.get("name")
        ]
        if recorder_names:
            status_response = client.describe_configuration_recorder_status(
                ConfigurationRecorderNames=recorder_names
            )
            recorder_statuses = status_response.get(
                "ConfigurationRecordersStatus", []
            )

    channel_response = client.describe_delivery_channels()
    delivery_channels = channel_response.get("DeliveryChannels", [])

    return {
        "region": active_region,
        "recorders": recorders,
        "recorder_statuses": recorder_statuses,
        "delivery_channels": delivery_channels,
    }


__all__ = ["collect_config_inventory"]
