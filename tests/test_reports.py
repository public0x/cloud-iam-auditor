"""Tests for machine-readable report renderers."""

import csv
import io
import json

from cloud_iam_auditor.models import Finding, Severity
from cloud_iam_auditor.reports import render_csv, render_json, render_sarif


def _finding() -> Finding:
    return Finding(
        rule_id="IAM001",
        title="Root MFA is disabled",
        severity=Severity.CRITICAL,
        resource="AWS account root user",
        description="MFA is not enabled.",
        evidence={"enabled": False, "count": 0},
        remediation="Enable MFA.",
    )


def test_json_report_contains_metadata_and_serialized_findings() -> None:
    result = json.loads(render_json([_finding()], {"account_id": "123456789012"}))

    assert result["account_id"] == "123456789012"
    assert result["findings"][0]["rule_id"] == "IAM001"
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert result["findings"][0]["evidence"] == {"count": 0, "enabled": False}


def test_csv_report_has_header_and_one_row_per_finding() -> None:
    result = render_csv([_finding()])
    rows = list(csv.DictReader(io.StringIO(result)))

    assert len(rows) == 1
    assert rows[0]["rule_id"] == "IAM001"
    assert rows[0]["severity"] == "CRITICAL"
    assert json.loads(rows[0]["evidence"]) == {"count": 0, "enabled": False}


def test_sarif_report_uses_2_1_0_and_maps_critical_to_error() -> None:
    result = json.loads(render_sarif([_finding()], {"account_id": "123456789012"}))

    assert result["version"] == "2.1.0"
    assert result["runs"][0]["properties"]["account_id"] == "123456789012"
    assert result["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "IAM001"
    assert result["runs"][0]["results"][0]["level"] == "error"
    assert result["runs"][0]["results"][0]["properties"]["remediation"] == "Enable MFA."


def test_sarif_report_supports_empty_results() -> None:
    result = json.loads(render_sarif([], {}))

    assert result["runs"][0]["results"] == []
    assert result["runs"][0]["tool"]["driver"]["rules"] == []
