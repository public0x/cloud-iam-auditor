"""Machine-readable report renderers for Cloud IAM Auditor."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable
from typing import Any

from cloud_iam_auditor.models import Finding

CSV_FIELDS = (
    "rule_id",
    "severity",
    "title",
    "resource",
    "description",
    "evidence",
    "remediation",
)

_SARIF_LEVELS = {
    "INFO": "note",
    "LOW": "note",
    "MEDIUM": "warning",
    "HIGH": "error",
    "CRITICAL": "error",
}


def render_json(findings: Iterable[Finding], metadata: dict[str, Any]) -> str:
    """Render findings and audit metadata as stable, indented JSON."""
    return json.dumps(
        {
            **metadata,
            "findings": [finding.to_dict() for finding in findings],
        },
        indent=2,
        sort_keys=True,
    )


def render_csv(findings: Iterable[Finding]) -> str:
    """Render one finding per CSV row, with evidence encoded as JSON."""
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for finding in findings:
        writer.writerow(
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "title": finding.title,
                "resource": finding.resource,
                "description": finding.description,
                "evidence": json.dumps(finding.evidence, sort_keys=True),
                "remediation": finding.remediation,
            }
        )
    return stream.getvalue()


def render_sarif(findings: Iterable[Finding], metadata: dict[str, Any]) -> str:
    """Render findings as SARIF 2.1.0 for code-scanning compatible tools."""
    items = list(findings)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in items:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "properties": {"tags": ["security", "cloud", "aws"]},
            },
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVELS[finding.severity.value],
                "message": {"text": f"{finding.title}: {finding.description}"},
                "properties": {
                    "severity": finding.severity.value,
                    "resource": finding.resource,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                },
            }
        )

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cloud IAM Auditor",
                        "informationUri": "https://github.com/public0x/cloud-iam-auditor",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": metadata,
            }
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True)


def render_report(
    findings: Iterable[Finding],
    output_format: str,
    metadata: dict[str, Any],
    *,
    text_report: str,
) -> str:
    """Select a supported report renderer."""
    items = list(findings)
    if output_format == "json":
        return render_json(items, metadata)
    if output_format == "csv":
        return render_csv(items)
    if output_format == "sarif":
        return render_sarif(items, metadata)
    if output_format == "text":
        return text_report
    raise ValueError(f"Unsupported report format: {output_format}")
