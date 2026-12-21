"""Tests for read-only GuardDuty inventory collection."""

from unittest.mock import MagicMock

from cloud_iam_auditor.guardduty_collector import collect_guardduty_inventory


def test_collects_detectors_in_selected_region() -> None:
    session = MagicMock()
    session.region_name = "ap-southeast-1"
    client = MagicMock()
    session.client.return_value = client
    client.list_detectors.return_value = {"DetectorIds": ["detector-1"]}
    client.get_detector.return_value = {\n        "Status": "ENABLED",\n        "FindingPublishingFrequency": "FIFTEEN_MINUTES",\n    }

    inventory = collect_guardduty_inventory(session)

    assert inventory["region"] == "ap-southeast-1"
    assert inventory["detectors"] == [
        {
            "detector_id": "detector-1",
            "Status": "ENABLED",
            "FindingPublishingFrequency": "FIFTEEN_MINUTES",
        }
    ]
    session.client.assert_called_once_with("guardduty", region_name="ap-southeast-1")
    client.get_detector.assert_called_once_with(DetectorId="detector-1")


def test_paginates_detector_ids_and_uses_region_fallback() -> None:
    session = MagicMock()
    session.region_name = None
    client = MagicMock()
    session.client.return_value = client
    client.list_detectors.side_effect = [
        {"DetectorIds": ["detector-1"], "NextToken": "next"},
        {"DetectorIds": ["detector-2"]},
    ]
    client.get_detector.side_effect = [
        {"Status": "ENABLED"},
        {"Status": "DISABLED"},
    ]

    inventory = collect_guardduty_inventory(session)

    assert inventory["region"] == "us-east-1"
    assert [item["detector_id"] for item in inventory["detectors"]] == [
        "detector-1",
        "detector-2",
    ]
    client.list_detectors.assert_any_call(NextToken="next")
