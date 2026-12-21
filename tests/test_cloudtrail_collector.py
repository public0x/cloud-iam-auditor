"""Tests for read-only CloudTrail inventory collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.cloudtrail_collector import collect_cloudtrail_inventory


def test_collects_trails_and_status_in_selected_region() -> None:
    session = MagicMock()
    client = MagicMock()
    session.region_name = "ap-southeast-1"
    session.client.return_value = client
    client.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "org-trail",
                "TrailARN": "arn:aws:cloudtrail:ap-southeast-1:123456789012:trail/org-trail",
                "IsMultiRegionTrail": True,
                "LogFileValidationEnabled": True,
            }
        ]
    }
    client.get_trail_status.return_value = {"IsLogging": True}

    inventory = collect_cloudtrail_inventory(session)

    assert inventory["region"] == "ap-southeast-1"
    assert inventory["trails"][0]["status"]["IsLogging"] is True
    session.client.assert_called_once_with(
        "cloudtrail", region_name="ap-southeast-1"
    )
    client.describe_trails.assert_called_once_with(includeShadowTrails=True)


def test_paginates_trail_results_and_uses_us_east_1_fallback() -> None:
    session = MagicMock()
    session.region_name = None
    client = MagicMock()
    session.client.return_value = client
    client.describe_trails.side_effect = [
        {"trailList": [{"Name": "first", "TrailARN": "arn:first"}], "NextToken": "next"},
        {"trailList": [{"Name": "second", "TrailARN": "arn:second"}]},
    ]
    client.get_trail_status.return_value = {"IsLogging": True}

    inventory = collect_cloudtrail_inventory(session)

    assert inventory["region"] == "us-east-1"
    assert [item["trail"]["Name"] for item in inventory["trails"]] == [
        "first",
        "second",
    ]
    assert client.describe_trails.call_count == 2
    client.describe_trails.assert_any_call(
        includeShadowTrails=True, NextToken="next"
    )
