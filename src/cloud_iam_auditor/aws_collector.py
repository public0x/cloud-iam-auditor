"""Read-only AWS IAM inventory collection."""
from __future__ import annotations
from typing import Any
import boto3
from botocore.exceptions import BotoCoreError, ClientError

def _pages(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[dict[str, Any]]:
    paginator=client.get_paginator(operation)
    items=[]
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(result_key, []))
    return items

def _policy_document(iam: Any, arn: str, cache: dict[str, Any]) -> Any:
    if arn not in cache:
        policy=iam.get_policy(PolicyArn=arn).get("Policy", {})
        version_id=policy.get("DefaultVersionId")
        if not version_id:
            cache[arn]=None
        else:
            version=iam.get_policy_version(PolicyArn=arn, VersionId=version_id).get("PolicyVersion", {})
            cache[arn]=version.get("Document")
    return cache[arn]

def _inline_document(iam: Any, kind: str, name: str, policy_name: str) -> Any:
    operation={"user":iam.get_user_policy,"group":iam.get_group_policy,"role":iam.get_role_policy}[kind]
    key={"user":"UserName","group":"GroupName","role":"RoleName"}[kind]
    return operation(**{"PolicyName":policy_name,key:name}).get("PolicyDocument")

def _principal_policies(iam: Any, kind: str, name: str, cache: dict[str, Any]) -> list[dict[str, Any]]:
    config={
        "user":("list_attached_user_policies","list_user_policies","UserName"),
        "group":("list_attached_group_policies","list_group_policies","GroupName"),
        "role":("list_attached_role_policies","list_role_policies","RoleName"),
    }
    managed_op,inline_op,key=config[kind]
    records=[]
    for policy in _pages(iam,managed_op,"AttachedPolicies",**{key:name}):
        arn=policy.get("PolicyArn")
        if not arn: continue
        records.append({"principal_type":kind,"principal_name":name,
            "policy_name":policy.get("PolicyName",arn.rsplit("/",1)[-1]),
            "policy_arn":arn,"document":_policy_document(iam,arn,cache)})
    for policy_name in _pages(iam,inline_op,"PolicyNames",**{key:name}):
        records.append({"principal_type":kind,"principal_name":name,
            "policy_name":policy_name,"policy_arn":None,
            "document":_inline_document(iam,kind,name,policy_name)})
    return records

def collect_iam_policy_inventory(iam: Any) -> list[dict[str, Any]]:
    """Collect identity policies attached to IAM users, groups, and roles."""
    cache={}
    records=[]
    for kind,operation,result_key,name_key in (
        ("user","list_users","Users","UserName"),
        ("group","list_groups","Groups","GroupName"),
        ("role","list_roles","Roles","RoleName"),
    ):
        for principal in _pages(iam,operation,result_key):
            records.extend(_principal_policies(iam,kind,principal[name_key],cache))
    return records

def collect_iam_inventory(session: boto3.Session | None = None) -> dict[str, Any]:
    """Collect read-only identity, MFA, access-key, and policy inventory."""
    active_session=session or boto3.Session()
    sts=active_session.client("sts")
    iam=active_session.client("iam")
    identity=sts.get_caller_identity()
    summary=iam.get_account_summary().get("SummaryMap",{})
    users=_pages(iam,"list_users","Users")
    user_mfa={}
    user_access_keys={}
    for user in users:
        username=user["UserName"]
        user_mfa[username]=_pages(iam,"list_mfa_devices","MFADevices",UserName=username)
        keys=_pages(iam,"list_access_keys","AccessKeyMetadata",UserName=username)
        enriched=[]
        for access_key in keys:
            item=dict(access_key)
            if access_key.get("Status")=="Active":
                last=iam.get_access_key_last_used(AccessKeyId=access_key["AccessKeyId"]).get("AccessKeyLastUsed",{})
                item["LastUsed"]=last.get("LastUsedDate")
            enriched.append(item)
        user_access_keys[username]=enriched
    return {"account_id":identity.get("Account",""),"caller_arn":identity.get("Arn",""),
        "account_summary":summary,"users":users,"user_mfa_devices":user_mfa,
        "user_access_keys":user_access_keys,"policy_documents":collect_iam_policy_inventory(iam)}

__all__=["collect_iam_inventory","collect_iam_policy_inventory","BotoCoreError","ClientError"]
