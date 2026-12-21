"""Command-line interface for Cloud IAM Auditor."""

import argparse
import sys
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloud_iam_auditor import __version__
from cloud_iam_auditor.access_analyzer_collector import collect_access_analyzer_inventory
from cloud_iam_auditor.access_analyzer_rules import evaluate_access_analyzer_checks
from cloud_iam_auditor.aws_collector import collect_iam_inventory
from cloud_iam_auditor.cloudtrail_collector import collect_cloudtrail_inventory
from cloud_iam_auditor.cloudtrail_rules import evaluate_cloudtrail_checks
from cloud_iam_auditor.config_collector import collect_config_inventory
from cloud_iam_auditor.config_rules import evaluate_config_checks
from cloud_iam_auditor.guardduty_collector import collect_guardduty_inventory
from cloud_iam_auditor.guardduty_rules import evaluate_guardduty_checks
from cloud_iam_auditor.policy_rules import evaluate_policy_checks
from cloud_iam_auditor.privilege_rules import evaluate_privilege_escalation_checks
from cloud_iam_auditor.reports import render_report
from cloud_iam_auditor.rules import evaluate_identity_checks
from cloud_iam_auditor.security_rules import (
    evaluate_password_policy_checks,
    evaluate_role_trust_policy_checks,
)
from cloud_iam_auditor.securityhub_collector import collect_securityhub_inventory
from cloud_iam_auditor.securityhub_rules import evaluate_securityhub_checks


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloud-iam-auditor",
        description="Read-only AWS IAM security auditing tool.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--profile", help="AWS CLI profile name (optional).")
    parser.add_argument(
        "--region",
        help="AWS region to audit (defaults to the AWS session region, then us-east-1).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "csv", "sarif"),
        default="text",
        help="Report format (default: text).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Deprecated alias for --format json.",
    )
    return parser


def _render_text(findings: list[Any], account_id: str, region: str) -> str:
    """Render a concise terminal report."""
    lines = [
        "Cloud IAM Auditor",
        f"Account: {account_id or 'unknown'}",
        f"AWS region: {region}",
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
                f"  Evidence: {__import__('json').dumps(finding.evidence, sort_keys=True)}",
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
        cloudtrail_inventory = collect_cloudtrail_inventory(session, region=args.region)
        guardduty_inventory = collect_guardduty_inventory(session, region=args.region)
        config_inventory = collect_config_inventory(session, region=args.region)
        securityhub_inventory = collect_securityhub_inventory(session, region=args.region)
        access_analyzer_inventory = collect_access_analyzer_inventory(session, region=args.region)
        findings = evaluate_identity_checks(inventory)
        findings.extend(evaluate_policy_checks(inventory))
        findings.extend(evaluate_password_policy_checks(inventory))
        findings.extend(evaluate_role_trust_policy_checks(inventory))
        findings.extend(evaluate_privilege_escalation_checks(inventory))
        findings.extend(evaluate_cloudtrail_checks(cloudtrail_inventory))
        findings.extend(evaluate_guardduty_checks(guardduty_inventory))
        findings.extend(evaluate_config_checks(config_inventory))
        findings.extend(evaluate_securityhub_checks(securityhub_inventory))
        findings.extend(evaluate_access_analyzer_checks(access_analyzer_inventory))
    except (BotoCoreError, ClientError) as exc:
        print(f"AWS audit failed: {exc}", file=sys.stderr)
        return 2

    metadata = {
        "tool": "Cloud IAM Auditor",
        "version": __version__,
        "account_id": inventory.get("account_id", ""),
        "caller_arn": inventory.get("caller_arn", ""),
        "regions": {
            "cloudtrail": cloudtrail_inventory["region"],
            "guardduty": guardduty_inventory["region"],
            "config": config_inventory["region"],
            "securityhub": securityhub_inventory["region"],
            "access_analyzer": access_analyzer_inventory["region"],
        },
    }
    output_format = "json" if args.json else args.format
    text_report = _render_text(
        findings,
        inventory.get("account_id", ""),
        cloudtrail_inventory["region"],
    )
    print(
        render_report(
            findings,
            output_format,
            metadata,
            text_report=text_report,
        )
    )
    return 1 if findings else 0
