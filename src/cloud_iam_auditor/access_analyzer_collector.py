"""Read-only AWS IAM Access Analyzer inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def _collect_pages(client: Any, operation: str, **kwargs: Any) -> list[dict[str, Any]]:
    """Collect all items from a token-based Access Analyzer operation."""
    items: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        request = dict(kwargs)
        if next_token:
            request["nextToken"] = next_token
        response = getattr(client, operation)(**request)
        items.extend(response.get("analyzers" if operation == "list_analyzers" else "findings", []))
        next_token = response.get("nextToken")
        if not next_token:
            return items


def collect_access_analyzer_inventory(
    session: boto3.Session | None = None,
    *,
    region: str | None = None,
) -> dict[str, Any]:
    """Collect analyzer metadata and active external-access findings in one region."""
    active_session = session or boto3.Session()
    active_region = region or active_session.region_name or "us-east-1"
    client = active_session.client("accessanalyzer", region_name=active_region)
    analyzers = _collect_pages(client, "list_analyzers")
    findings: list[dict[str, Any]] = []

    for analyzer in analyzers:
        arn = analyzer.get("arn")
        if not arn:
            continue
        findings.extend(
            _collect_pages(
                client,
                "list_findings",
                analyzerArn=arn,
                filter={
                    "status": [{"value": "ACTIVE", "comparison": "EQUALS"}],
                    "findingType": [{"value": "ExternalAccess", "comparison": "EQUALS"}],
                },
            )
        )

    return {"region": active_region, "analyzers": analyzers, "findings": findings}


__all__ = ["collect_access_analyzer_inventory"]
