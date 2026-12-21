"""Read-only AWS IAM inventory collection."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def _pages(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[Any]:
    """Collect every page from a boto3 paginator."""
    paginator = client.get_paginator(operation)
    items: list[Any] = []
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(result_key, []))
    return items


def _policy_document(iam: Any, arn: str, cache: dict[str, Any]) -> Any:
    """Fetch and cache the default version of an attached managed policy."""
    if arn not in cache:
        policy = iam.get_policy(PolicyArn=arn).get("Policy", {})
        version_id = policy.get("DefaultVersionId")
        if not version_id:
            cache[arn] = None
        else:
            version = iam.get_policy_version(
                PolicyArn=arn, VersionId=version_id
            ).get("PolicyVersion", {})
            cache[arn] = version.get("Document")
    return cache[arn]


def _inline_document(iam: Any, kind: str, name: str, policy_name: str) -> Any:
    """Fetch one inline policy document using the matching IAM API."""
    operation = {
        "user": iam.get_user_policy,
        "group": iam.get_group_policy,
        "role": iam.get_role_policy,
    }[kind]
    name_key = {
        "user": "UserName",
        "group": "GroupName",
        "role": "RoleName",
    }[kind]
    return operation(**{"PolicyName": policy_name, name_key: name}).get(
        "PolicyDocument"
    )


def _principal_policies(
    iam: Any, kind: str, name: str, cache: dict[str, Any]
) -> list[dict[str, Any]]:
    """Collect managed and inline policies for one IAM principal."""
    config = {
        "user": ("list_attached_user_policies", "list_user_policies", "UserName"),
        "group": ("list_attached_group_policies", "list_group_policies", "GroupName"),
        "role": ("list_attached_role_policies", "list_role_policies", "RoleName"),
    }
    managed_op, inline_op, key = config[kind]
    records: list[dict[str, Any]] = []

    for policy in _pages(iam, managed_op, "AttachedPolicies", **{key: name}):
        arn = policy.get("PolicyArn")
        if not arn:
            continue
        records.append(
            {
                "principal_type": kind,
                "principal_name": name,
                "policy_name": policy.get("PolicyName", arn.rsplit("/", 1)[-1]),
                "policy_arn": arn,
                "document": _policy_document(iam, arn, cache),
            }
        )

    for policy_name in _pages(iam, inline_op, "PolicyNames", **{key: name}):
        records.append(
            {
                "principal_type": kind,
                "principal_name": name,
                "policy_name": policy_name,
                "policy_arn": None,
                "document": _inline_document(iam, kind, name, policy_name),
            }
        )
    return records


def collect_iam_policy_inventory(iam: Any) -> list[dict[str, Any]]:
    """Collect identity policies attached to IAM users, groups, and roles."""
    cache: dict[str, Any] = {}
    records: list[dict[str, Any]] = []
    principals = (
        ("user", "list_users", "Users", "UserName"),
        ("group", "list_groups", "Groups", "GroupName"),
        ("role", "list_roles", "Roles", "RoleName"),
    )
    for kind, operation, result_key, name_key in principals:
        for principal in _pages(iam, operation, result_key):
            records.extend(
                _principal_policies(iam, kind, principal[name_key], cache)
            )
    return records


def collect_role_trust_policies(iam: Any) -> list[dict[str, Any]]:
    """Collect trust policies from IAM roles without changing role configuration."""
    records: list[dict[str, Any]] = []
    for role in _pages(iam, "list_roles", "Roles"):
        role_name = role.get("RoleName")
        if not role_name:
            continue
        response = iam.get_role(RoleName=role_name)
        role_data = response.get("Role", {})
        records.append(
            {
                "role_name": role_name,
                "arn": role_data.get("Arn", role.get("Arn", "")),
                "document": role_data.get("AssumeRolePolicyDocument"),
            }
        )
    return records


def _collect_password_policy(iam: Any) -> dict[str, Any] | None:
    """Return the account password policy, or None when no custom policy exists."""
    try:
        return iam.get_account_password_policy().get("PasswordPolicy", {})
    except ClientError as exc:
        error = exc.response.get("Error", {})
        if error.get("Code") == "NoSuchEntity":
            return None
        raise


def _collect_login_profiles(iam: Any, users: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Collect console login-profile metadata without retrieving password material."""
    profiles: dict[str, dict[str, Any]] = {}
    for user in users:
        username = user.get("UserName")
        if not username:
            continue
        try:
            profile = iam.get_login_profile(UserName=username).get("LoginProfile", {})
        except ClientError as exc:
            error = exc.response.get("Error", {})
            if error.get("Code") == "NoSuchEntity":
                continue
            raise
        if profile:
            profiles[username] = {
                "CreateDate": profile.get("CreateDate"),
                "PasswordResetRequired": profile.get("PasswordResetRequired", False),
            }
    return profiles


def collect_iam_inventory(session: boto3.Session | None = None) -> dict[str, Any]:
    """Collect read-only identity, MFA, console-profile, access-key, and policy metadata."""
    active_session = session or boto3.Session()
    sts = active_session.client("sts")
    iam = active_session.client("iam")

    identity = sts.get_caller_identity()
    summary = iam.get_account_summary().get("SummaryMap", {})
    users = _pages(iam, "list_users", "Users")
    user_mfa: dict[str, list[dict[str, Any]]] = {}
    user_access_keys: dict[str, list[dict[str, Any]]] = {}

    for user in users:
        username = user["UserName"]
        user_mfa[username] = _pages(
            iam, "list_mfa_devices", "MFADevices", UserName=username
        )
        keys = _pages(
            iam, "list_access_keys", "AccessKeyMetadata", UserName=username
        )
        enriched_keys: list[dict[str, Any]] = []
        for access_key in keys:
            item = dict(access_key)
            if access_key.get("Status") == "Active":
                last_used = iam.get_access_key_last_used(
                    AccessKeyId=access_key["AccessKeyId"]
                ).get("AccessKeyLastUsed", {})
                item["LastUsed"] = last_used.get("LastUsedDate")
            enriched_keys.append(item)
        user_access_keys[username] = enriched_keys

    return {
        "account_id": identity.get("Account", ""),
        "caller_arn": identity.get("Arn", ""),
        "account_summary": summary,
        "account_password_policy": _collect_password_policy(iam),
        "users": users,
        "user_mfa_devices": user_mfa,
        "user_login_profiles": _collect_login_profiles(iam, users),
        "user_access_keys": user_access_keys,
        "policy_documents": collect_iam_policy_inventory(iam),
        "role_trust_policies": collect_role_trust_policies(iam),
    }


__all__ = [
    "collect_iam_inventory",
    "collect_iam_policy_inventory",
    "collect_role_trust_policies",
    "BotoCoreError",
    "ClientError",
]
