"""Tests for read-only IAM Access Analyzer collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.access_analyzer_collector import collect_access_analyzer_inventory


def test_collects_analyzers_and_active_external_findings_across_pages() -> None:
    session = MagicMock()
    session.region_name = "ap-southeast-1"
    client = MagicMock()
    session.client.return_value = client
    client.list_analyzers.side_effect = [
        {"analyzers": [{"arn": "analyzer-1"}], "nextToken": "page-2"},
        {"analyzers": [{"arn": "analyzer-2"}]},
    ]
    client.list_findings.side_effect = [
        {"findings": [{"id": "finding-1"}], "nextToken": "findings-page-2"},
        {"findings": [{"id": "finding-2"}]},
        {"findings": [{"id": "finding-3"}]},
    ]

    result = collect_access_analyzer_inventory(session)

    assert result["region"] == "ap-southeast-1"
    assert [item["arn"] for item in result["analyzers"]] == ["analyzer-1", "analyzer-2"]
    assert [item["id"] for item in result["findings"]] == [
        "finding-1",
        "finding-2",
        "finding-3",
    ]
    client.list_analyzers.assert_any_call(nextToken="page-2")
    assert client.list_findings.call_count == 3


def test_defaults_to_us_east_1_when_no_region_is_configured() -> None:
    session = MagicMock()
    session.region_name = None
    session.client.return_value.list_analyzers.return_value = {"analyzers": []}

    result = collect_access_analyzer_inventory(session)

    assert result == {"region": "us-east-1", "analyzers": [], "findings": []}
    session.client.assert_called_once_with("accessanalyzer", region_name="us-east-1")
