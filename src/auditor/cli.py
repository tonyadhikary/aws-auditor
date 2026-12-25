"""The `auditor` command."""

import argparse
import sys
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from auditor import approvals, dashboard_server
from auditor.errors import short_reason
from auditor.fixes import FIXES, can_fix
from auditor.models import SEVERITY_ORDER, WASTE_CHECKS, Finding, ScanResult, Settings
from auditor.scanner import scan
from auditor.store import SOLVED

DEFAULT_REGIONS = ["us-east-1", "ap-south-1"]


def main(argv: list[str] | None = None) -> int:
    """Returns 0 when the command finished, or 2 when any part of it could not."""
    options = _parse_options(argv)
    commands = {
        "scan": _scan,
        "list": _list,
        "approve": _approve,
        "history": _history,
        "dashboard": lambda options: dashboard_server.run(options.port),
    }
    return commands[options.command](options)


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
    store = approvals.saved_findings()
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


def _approve(options: argparse.Namespace) -> int:
    try:
        item = approvals.saved_findings().get(options.finding_id)
    except (ClientError, BotoCoreError) as error:
        print(f"Could not read the saved finding: {short_reason(error)}", file=sys.stderr)
        return 2
    if item is None or "check" not in item:
        print("There is no saved finding with that ID. See: auditor list", file=sys.stderr)
        return 2
    if not can_fix(item):
        print("This kind of finding has to be fixed by hand.", file=sys.stderr)
        return 2

    print(f"{item['title']}\n{item['resource_id']} in {item['region']}\n")
    print(f"If you approve:\n{FIXES[item['check']].explanation}\n")
    if not _confirmed():
        print("Nothing was changed.")
        return 2

    print("Working. This can take up to five minutes...")
    try:
        result = approvals.request_fix(options.finding_id)
    except approvals.NotStarted as error:
        print(f"Could not start the fix: {error}", file=sys.stderr)
        return 2
    except approvals.LostContact as error:
        print(
            f"Lost contact ({error}), so the fix may still have run. See: auditor history",
            file=sys.stderr,
        )
        return 2
    print(f"{result['status']}: {result['message']}")
    return 0 if result["status"] in SOLVED else 2


def _confirmed() -> bool:
    try:
        return input('Type "yes" to approve: ').strip() == "yes"
    except EOFError:  # nobody is at the keyboard
        return False


def _history(options: argparse.Namespace) -> int:
    try:
        entries = approvals.action_log().entries()
    except (ClientError, BotoCoreError) as error:
        print(f"Could not read the action log: {short_reason(error)}", file=sys.stderr)
        return 2
    if not entries:
        print("No fixes have been approved yet.")
    for entry in entries:
        print(f"{_readable(entry['time'])}  {entry['event']:<8} {entry['finding_id']}")
        print(f"        {entry['message']}")
        if entry["undo"]:
            print(f"        To undo: {entry['undo']}")
        print(f"        Approved by {entry['approved_by']}\n")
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
    approve_command = commands.add_parser("approve", help="fix one finding, after you confirm")
    approve_command.add_argument("finding_id", help="the ID shown by: auditor list")
    commands.add_parser("history", help="show every approved fix and what happened")
    dashboard_command = commands.add_parser("dashboard", help="open the dashboard in a browser")
    dashboard_command.add_argument("--port", type=int, default=8765)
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
