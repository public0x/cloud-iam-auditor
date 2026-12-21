"""Command-line interface for Cloud IAM Auditor."""

import argparse
import json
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
from cloud_iam_auditor.region_discovery import discover_enabled_regions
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
    region_group = parser.add_mutually_exclusive_group()
    region_group.add_argument(
        "--region",
        help="AWS region to audit (defaults to the AWS session region, then us-east-1).",
    )
    region_group.add_argument(
        "--all-regions",
        action="store_true",
        help="Audit every enabled region in the current AWS partition.",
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
        f"AWS region(s): {region}",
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
        if args.all_regions:
            audited_regions = discover_enabled_regions(session)
            if not audited_regions:
                print("AWS audit failed: no enabled AWS regions were discovered.", file=sys.stderr)
                return 2
        else:
            audited_regions = [args.region or session.region_name or "us-east-1"]

        inventory = collect_iam_inventory(session)
        findings = evaluate_identity_checks(inventory)
        findings.extend(evaluate_policy_checks(inventory))
        findings.extend(evaluate_password_policy_checks(inventory))
        findings.extend(evaluate_role_trust_policy_checks(inventory))
        findings.extend(evaluate_privilege_escalation_checks(inventory))

        for region in audited_regions:
            cloudtrail_inventory = collect_cloudtrail_inventory(session, region=region)
            guardduty_inventory = collect_guardduty_inventory(session, region=region)
            config_inventory = collect_config_inventory(session, region=region)
            securityhub_inventory = collect_securityhub_inventory(session, region=region)
            access_analyzer_inventory = collect_access_analyzer_inventory(session, region=region)
            findings.extend(evaluate_cloudtrail_checks(cloudtrail_inventory))
            findings.extend(evaluate_guardduty_checks(guardduty_inventory))
            findings.extend(evaluate_config_checks(config_inventory))
            findings.extend(evaluate_securityhub_checks(securityhub_inventory))
            findings.extend(evaluate_access_analyzer_checks(access_analyzer_inventory))
    except (BotoCoreError, ClientError) as exc:
        print(f"AWS audit failed: {exc}", file=sys.stderr)
        return 2

    region_display = ", ".join(audited_regions)
    metadata = {
        "tool": "Cloud IAM Auditor",
        "version": __version__,
        "account_id": inventory.get("account_id", ""),
        "caller_arn": inventory.get("caller_arn", ""),
        "regions": {
            "cloudtrail": audited_regions,
            "guardduty": audited_regions,
            "config": audited_regions,
            "securityhub": audited_regions,
            "access_analyzer": audited_regions,
        },
    }
    output_format = "json" if args.json else args.format
    text_report = _render_text(
        findings,
        inventory.get("account_id", ""),
        region_display,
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
