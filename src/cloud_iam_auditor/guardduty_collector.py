"""Read-only Amazon GuardDuty detector inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def collect_guardduty_inventory(
    session: boto3.Session | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Collect detector configuration in one explicitly selected AWS region."""
    active_session = session or boto3.Session()
    active_region = region or active_session.region_name or "us-east-1"
    client = active_session.client("guardduty", region_name=active_region)
    detector_ids: list[str] = []
    next_token: str | None = None

    while True:
        request: dict[str, Any] = {}
        if next_token:
            request["NextToken"] = next_token
        response = client.list_detectors(**request)
        detector_ids.extend(response.get("DetectorIds", []))
        next_token = response.get("NextToken")
        if not next_token:
            break

    detectors = [
        {"detector_id": detector_id, **client.get_detector(DetectorId=detector_id)}
        for detector_id in detector_ids
    ]
    return {"region": active_region, "detectors": detectors}


__all__ = ["collect_guardduty_inventory"]
