"""Read-only AWS IAM inventory collection."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def _pages(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[dict[str, Any]]:
    """Collect every page from a boto3 paginator."""
    paginator = client.get_paginator(operation)
    items: list[dict[str, Any]] = []
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(result_key, []))
    return items


def collect_iam_inventory(session: boto3.Session | None = None) -> dict[str, Any]:
    """Collect read-only identity, MFA, and access-key inventory.

    Uses only read-only IAM operations and STS GetCallerIdentity. No credentials
    are accepted as arguments or persisted by this module.
    """
    active_session = session or boto3.Session()
    sts = active_session.client("sts")
    iam = active_session.client("iam")

    identity = sts.get_caller_identity()
    account_summary = iam.get_account_summary().get("SummaryMap", {})
    users = _pages(iam, "list_users", "Users")

    user_mfa: dict[str, list[dict[str, Any]]] = {}
    user_access_keys: dict[str, list[dict[str, Any]]] = {}
    for user in users:
        username = user["UserName"]
        user_mfa[username] = _pages(
            iam,
            "list_mfa_devices",
            "MFADevices",
            UserName=username,
        )

        access_keys = _pages(
            iam,
            "list_access_keys",
            "AccessKeyMetadata",
            UserName=username,
        )
        enriched_keys: list[dict[str, Any]] = []
        for access_key in access_keys:
            key_data = dict(access_key)
            if access_key.get("Status") == "Active":
                last_used = iam.get_access_key_last_used(
                    AccessKeyId=access_key["AccessKeyId"]
                ).get("AccessKeyLastUsed", {})
                key_data["LastUsed"] = last_used.get("LastUsedDate")
            enriched_keys.append(key_data)
        user_access_keys[username] = enriched_keys

    return {
        "account_id": identity.get("Account", ""),
        "caller_arn": identity.get("Arn", ""),
        "account_summary": account_summary,
        "users": users,
        "user_mfa_devices": user_mfa,
        "user_access_keys": user_access_keys,
    }


__all__ = ["collect_iam_inventory", "BotoCoreError", "ClientError"]
