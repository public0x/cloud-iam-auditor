"""Tests for CLI argument parsing and backwards compatibility."""

from cloud_iam_auditor.cli import build_parser


def test_text_is_the_default_report_format() -> None:
    args = build_parser().parse_args([])
    assert args.format == "text"
    assert args.json is False


def test_format_option_accepts_csv_and_sarif() -> None:
    assert build_parser().parse_args(["--format", "csv"]).format == "csv"
    assert build_parser().parse_args(["--format", "sarif"]).format == "sarif"


def test_json_flag_remains_available_as_compatibility_alias() -> None:
    args = build_parser().parse_args(["--json"])
    assert args.json is True
