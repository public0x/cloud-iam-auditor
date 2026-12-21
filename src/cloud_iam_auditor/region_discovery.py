"""AWS region discovery for opt-in-aware regional audits."""

from __future__ import annotations

from typing import Any

import boto3

ACTIVE_OPT_IN_STATES = {"opt-in-not-required", "opted-in"}


def discover_enabled_regions(
    session: boto3.Session | None = None,
    *,
    discovery_region: str | None = None,
) -> list[str]:
    """Return enabled AWS regions in the caller's current AWS partition."""
    active_session = session or boto3.Session()
    client_region = discovery_region or active_session.region_name or "us-east-1"
    ec2 = active_session.client("ec2", region_name=client_region)
    response: dict[str, Any] = ec2.describe_regions(AllRegions=True)
    regions = {
        item["RegionName"]
        for item in response.get("Regions", [])
        if item.get("RegionName")
        and item.get("OptInStatus", "opt-in-not-required") in ACTIVE_OPT_IN_STATES
    }
    return sorted(regions)


__all__ = ["discover_enabled_regions"]
