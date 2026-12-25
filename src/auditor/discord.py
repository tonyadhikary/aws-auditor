"""Writes and sends Discord alerts."""

import json
import os
import urllib.error
import urllib.request

import boto3

from auditor.models import SEVERITY_ORDER, CheckFailure, Finding

MAX_MESSAGE = 2000  # Discord refuses anything longer
MAX_FAILURES = 5
WEBHOOK_START = "https://discord.com/api/webhooks/"


class DiscordError(Exception):
    """An alert could not be sent. Never contains the webhook, which works like a password."""


def alert_message(findings: list[Finding], failures: list[CheckFailure]) -> str | None:
    """Returns None when there is nothing to report."""
    if not findings and not failures:
        return None
    # Write the failures first, because they must never be the part that is cut off.
    failure_text = _describe_failures(failures)
    if not findings:
        return failure_text

    lines = [f"**AWS auditor: {_count(len(findings), 'new problem')}**"]
    footer = "\nMore not shown. See all: `auditor list`"
    space = MAX_MESSAGE - len(lines[0]) - len(footer) - len(failure_text) - len("\n\n")
    for finding in sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity]):
        text = _describe_finding(finding)
        space -= len(text) + 1
        if space < 0:
            lines.append(footer.strip())
            break
        lines.append(text)
    message = "\n".join(lines)
    return f"{message}\n\n{failure_text}" if failure_text else message


def saved_webhook() -> str:
    reply = boto3.client("ssm").get_parameter(
        Name=os.environ["WEBHOOK_PARAMETER"], WithDecryption=True
    )
    return reply["Parameter"]["Value"].strip()


def send(webhook: str, message: str) -> None:
    if not webhook.startswith(WEBHOOK_START):
        raise DiscordError("The saved value is not a Discord webhook")
    # "allowed_mentions" stops a resource called "@everyone" from pinging people.
    body = {"content": message, "allowed_mentions": {"parse": []}}
    request = urllib.request.Request(
        webhook,
        data=json.dumps(body).encode(),
        # Discord blocks Python's default User-Agent.
        headers={"Content-Type": "application/json", "User-Agent": "aws-auditor/0.1"},
    )
    try:
        urllib.request.urlopen(request, timeout=10).close()
    except urllib.error.HTTPError as error:
        raise DiscordError(f"Discord replied with HTTP {error.code}") from None
    except OSError as error:
        raise DiscordError(f"Could not reach Discord: {type(error).__name__}") from None


def _describe_finding(finding: Finding) -> str:
    details = [f"`{_short(finding.resource_id)}` in {finding.region}"]
    if finding.monthly_cost is not None:
        details.append(f"about ${finding.monthly_cost:.2f} a month")
    details.append(f"ID `{finding.finding_id}`")
    return f"**{finding.severity}** {_short(finding.title)}\n{', '.join(details)}"


def _describe_failures(failures: list[CheckFailure]) -> str:
    if not failures:
        return ""
    lines = [f"**{_count(len(failures), 'check')} failed, so the scan is incomplete**"]
    lines += [_short(str(failure)) for failure in failures[:MAX_FAILURES]]
    if len(failures) > MAX_FAILURES:
        lines.append(f"...and {len(failures) - MAX_FAILURES} more")
    return "\n".join(lines)


def _count(number: int, word: str) -> str:
    return f"{number} {word}" if number == 1 else f"{number} {word}s"


def _short(text: str, limit: int = 150) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."
