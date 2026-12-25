"""The `auditor` command."""

import argparse
import sys
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from auditor.errors import short_reason
from auditor.models import SEVERITY_ORDER, Finding, ScanResult, Settings
from auditor.scanner import scan
from auditor.store import SOLVED, FindingStore

DEFAULT_REGIONS = ["us-east-1", "ap-south-1"]
# These match the names in the Terraform folder.
TABLE_NAME = "aws-auditor-findings"
TABLE_REGION = "us-east-1"
WASTE_CHECKS = {"unattached-disk", "idle-server"}


def main(argv: list[str] | None = None) -> int:
    """Returns 0 when the command finished, or 2 when any part of it could not."""
    options = _parse_options(argv)
    return _list(options) if options.command == "list" else _scan(options)


def _scan(options: argparse.Namespace) -> int:
    regions = options.region or DEFAULT_REGIONS
    print(f"Scanning {', '.join(regions)} (read-only)...\n")
    try:
        result = scan(boto3.Session(), regions, settings=_settings(options))
    except (ClientError, BotoCoreError) as error:
        print(f"Could not log in to AWS: {short_reason(error)}", file=sys.stderr)
        print("Check your login with: aws sts get-caller-identity", file=sys.stderr)
        return 2

    _print_result(result)
    return 2 if result.failures else 0


def _list(options: argparse.Namespace) -> int:
    store = FindingStore(boto3.resource("dynamodb", region_name=TABLE_REGION).Table(TABLE_NAME))
    try:
        items = store.findings()
        last_scan = store.last_scan()
    except (ClientError, BotoCoreError) as error:
        print(f"Could not read saved findings: {short_reason(error)}", file=sys.stderr)
        return 2

    if last_scan is None:
        print("No scan has finished yet.")
        return 0
    for item in sorted(items, key=lambda i: SEVERITY_ORDER[i["severity"]]):
        if options.all or item["status"] not in SOLVED:
            print(f"{item['severity']:<7} {item['title']}")
            print(f"        {item['resource_id']} in {item['region']}")
            print(f"        {item['status']}, first seen {_readable(item['first_seen'])}")
            print(f"        ID: {item['id']}\n")
    for failure in last_scan["failures"]:
        print(f"FAILED  {failure}")
    count = sum(1 for item in items if item["status"] not in SOLVED)
    print(f"{count} open. Last scan: {_readable(last_scan['started_at'])}.")
    return 0


def _readable(time: str) -> str:
    return f"{datetime.fromisoformat(time):%Y-%m-%d %H:%M} UTC"


def _parse_options(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="auditor", description="Find AWS waste and risk.")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_command = commands.add_parser("scan", help="scan the account without changing it")
    scan_command.add_argument(
        "--region", action="append", help="region to scan; repeat for more than one"
    )
    scan_command.add_argument(
        "--min-disk-age-days",
        type=_zero_or_more,
        default=Settings.min_disk_age_days,
        help="report unattached disks at least this old (default: %(default)s)",
    )
    scan_command.add_argument(
        "--max-key-age-days",
        type=_zero_or_more,
        default=Settings.max_key_age_days,
        help="report access keys older than this (default: %(default)s)",
    )
    scan_command.add_argument(
        "--required-tag",
        action="append",
        help="tag every resource should have; repeat for more than one (default: Project, Owner)",
    )
    list_command = commands.add_parser("list", help="show the findings saved by the daily scan")
    list_command.add_argument("--all", action="store_true", help="include solved findings")
    return parser.parse_args(argv)


def _settings(options: argparse.Namespace) -> Settings:
    return Settings(
        min_disk_age_days=options.min_disk_age_days,
        max_key_age_days=options.max_key_age_days,
        required_tags=tuple(options.required_tag or Settings.required_tags),
    )


def _zero_or_more(text: str) -> int:
    number = int(text)
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return number


def _print_result(result: ScanResult) -> None:
    for finding in sorted(result.findings, key=lambda f: SEVERITY_ORDER[f.severity]):
        print(f"{finding.severity:<7} {finding.title}")
        print(f"        {finding.resource_id} in {finding.region}")
        if finding.check in WASTE_CHECKS:
            print(f"        Cost: {_describe_cost(finding)}")
        print(f"        Fix: {finding.fix or 'review by hand'}")
        print(f"        ID: {finding.finding_id}\n")

    for failure in result.failures:
        print(f"FAILED  {failure}")

    count = len(result.findings)
    if result.failures:
        print(f"\nScan INCOMPLETE: {count} found, but {len(result.failures)} checks failed.")
    elif count == 0:
        print("No problems found.")
    else:
        high = sum(1 for finding in result.findings if finding.severity == "HIGH")
        medium = sum(1 for finding in result.findings if finding.severity == "MEDIUM")
        low = sum(1 for finding in result.findings if finding.severity == "LOW")
        word = "problem" if count == 1 else "problems"
        print(f"{count} {word} found ({high} high, {medium} medium, {low} low).")
    _print_total_waste(result.findings)


def _describe_cost(finding: Finding) -> str:
    if finding.monthly_cost is None:
        return "unknown"
    return f"about ${finding.monthly_cost:.2f} a month"


def _print_total_waste(findings: list[Finding]) -> None:
    costs = [finding.monthly_cost for finding in findings if finding.check in WASTE_CHECKS]
    known = [cost for cost in costs if cost is not None]
    if known:
        # If any cost is unknown, the real total is higher than what we can add up.
        about = "about" if len(known) == len(costs) else "at least"
        print(f"Estimated waste: {about} ${sum(known):.2f} a month.")
