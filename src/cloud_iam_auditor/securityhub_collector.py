"""Read-only AWS Security Hub inventory collection."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import ClientError


def collect_securityhub_inventory(
    session: boto3.Session | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Collect Security Hub hub status and enabled standards in one region."""
    active_session = session or boto3.Session()
    active_region = region or active_session.region_name or "us-east-1"
    client = active_session.client("securityhub", region_name=active_region)

    try:
        hub = client.describe_hub()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return {"region": active_region, "hub": None, "standards": []}
        raise

    standards: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        request: dict[str, Any] = {}
        if next_token:
            request["NextToken"] = next_token
        response = client.get_enabled_standards(**request)
        standards.extend(response.get("StandardsSubscriptions", []))
        next_token = response.get("NextToken")
        if not next_token:
            break

    return {"region": active_region, "hub": hub, "standards": standards}


__all__ = ["collect_securityhub_inventory"]
