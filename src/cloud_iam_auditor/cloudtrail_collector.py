"""Read-only CloudTrail inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def collect_cloudtrail_inventory(
    session: boto3.Session | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Collect trails and logging status in one explicitly selected AWS region."""
    active_session = session or boto3.Session()
    active_region = region or active_session.region_name or "us-east-1"
    client = active_session.client("cloudtrail", region_name=active_region)

    trails: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        request: dict[str, Any] = {"includeShadowTrails": True}
        if next_token:
            request["NextToken"] = next_token
        response = client.describe_trails(**request)
        trails.extend(response.get("trailList", []))
        next_token = response.get("NextToken")
        if not next_token:
            break

    records: list[dict[str, Any]] = []
    for trail in trails:
        trail_name = trail.get("Name") or trail.get("TrailARN") or "unknown trail"
        trail_arn = trail.get("TrailARN") or trail_name
        status = client.get_trail_status(Name=trail_arn)
        records.append({"trail": trail, "status": status})

    return {"region": active_region, "trails": records}


__all__ = ["collect_cloudtrail_inventory"]
