"""The `auditor` command."""

import argparse
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from auditor.models import ScanResult
from auditor.scanner import scan, short_reason

DEFAULT_REGIONS = ["us-east-1", "ap-south-1"]
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def main(argv: list[str] | None = None) -> int:
    """Returns 0 when the scan finished, or 2 when any part of it could not."""
    options = _parse_options(argv)
    regions = options.region or DEFAULT_REGIONS
    print(f"Scanning {', '.join(regions)} (read-only)...\n")
    try:
        result = scan(boto3.Session(), regions, min_disk_age_days=options.min_disk_age_days)
    except (ClientError, BotoCoreError) as error:
        print(f"Could not log in to AWS: {short_reason(error)}", file=sys.stderr)
        print("Check your login with: aws sts get-caller-identity", file=sys.stderr)
        return 2

    _print_result(result)
    return 2 if result.failures else 0


def _parse_options(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="auditor", description="Find AWS waste and risk.")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_command = commands.add_parser("scan", help="scan the account without changing it")
    scan_command.add_argument(
        "--region", action="append", help="region to scan; repeat for more than one"
    )
    scan_command.add_argument(
        "--min-disk-age-days", type=_zero_or_more, default=7, help="default: %(default)s"
    )
    return parser.parse_args(argv)


def _zero_or_more(text: str) -> int:
    number = int(text)
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return number


def _print_result(result: ScanResult) -> None:
    for finding in sorted(result.findings, key=lambda f: SEVERITY_ORDER[f.severity]):
        print(f"{finding.severity:<7} {finding.title}")
        print(f"        {finding.resource_id} in {finding.region}")
        print(f"        Fix: {finding.fix or 'review by hand'}")
        print(f"        ID: {finding.finding_id}\n")

    for failure in result.failures:
        print(f"FAILED  {failure.check} in {failure.region}: {failure.reason}")

    count = len(result.findings)
    if result.failures:
        print(f"\nScan INCOMPLETE: {count} found, but {len(result.failures)} checks failed.")
    elif count == 0:
        print("No problems found.")
    else:
        high = sum(1 for finding in result.findings if finding.severity == "HIGH")
        medium = sum(1 for finding in result.findings if finding.severity == "MEDIUM")
        word = "problem" if count == 1 else "problems"
        print(f"{count} {word} found ({high} high, {medium} medium).")
