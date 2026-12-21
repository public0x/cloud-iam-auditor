"""Command-line interface for Cloud IAM Auditor."""

import argparse
import json
import sys
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloud_iam_auditor import __version__
from cloud_iam_auditor.aws_collector import collect_iam_inventory
from cloud_iam_auditor.policy_rules import evaluate_policy_checks
from cloud_iam_auditor.privilege_rules import evaluate_privilege_escalation_checks
from cloud_iam_auditor.rules import evaluate_identity_checks
from cloud_iam_auditor.security_rules import (
    evaluate_password_policy_checks,
    evaluate_role_trust_policy_checks,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloud-iam-auditor",
        description="Read-only AWS IAM security auditing tool.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--profile", help="AWS CLI profile name (optional).")
    parser.add_argument("--region", help="AWS region for the STS client (optional).")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON.")
    return parser


def _render_text(findings: list[Any], account_id: str) -> str:
    """Render a concise terminal report."""
    lines = [
        "Cloud IAM Auditor",
        f"Account: {account_id or 'unknown'}",
        f"Findings: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("No findings from the currently implemented checks.")

    for finding in findings:
        lines.extend(
            [
                f"[{finding.severity.value}] {finding.rule_id} - {finding.title}",
                f"  Resource: {finding.resource}",
                f"  Why: {finding.description}",
                f"  Evidence: {json.dumps(finding.evidence, sort_keys=True)}",
                f"  Remediation: {finding.remediation}",
                "",
            ]
        )
    return "\n".join(lines)


def main() -> int:
    """Run a read-only AWS IAM audit."""
    args = build_parser().parse_args()
    try:
        session = boto3.Session(
            profile_name=args.profile,
            region_name=args.region,
        )
        inventory = collect_iam_inventory(session)
        findings = evaluate_identity_checks(inventory)
        findings.extend(evaluate_policy_checks(inventory))
        findings.extend(evaluate_password_policy_checks(inventory))
        findings.extend(evaluate_role_trust_policy_checks(inventory))
        findings.extend(evaluate_privilege_escalation_checks(inventory))
    except (BotoCoreError, ClientError) as exc:
        print(f"AWS audit failed: {exc}", file=sys.stderr)
        return 2

    if args.json:
        report = {
            "account_id": inventory.get("account_id", ""),
            "caller_arn": inventory.get("caller_arn", ""),
            "findings": [finding.to_dict() for finding in findings],
        }
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_render_text(findings, inventory.get("account_id", "")))

    return 1 if findings else 0
