"""Command-line interface for Cloud IAM Auditor."""

import argparse

from cloud_iam_auditor import __version__


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloud-iam-auditor",
        description="Read-only AWS IAM security auditing tool.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main() -> int:
    """Run the command-line interface."""
    build_parser().parse_args()
    return 0
