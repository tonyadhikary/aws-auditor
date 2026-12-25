import io
import json
import urllib.error

import pytest

from auditor import discord
from auditor.models import CheckFailure, Finding

WEBHOOK = "https://discord.com/api/webhooks/1/secret-token"


def make_finding(number=1, severity="MEDIUM", **details):
    return Finding(
        check="unattached-disk",
        severity=severity,
        account_id="123456789012",
        region="us-east-1",
        resource_id=f"vol-{number}",
        title="Disk is not attached",
        **details,
    )


def test_message_lists_high_severity_first():
    findings = [make_finding(1, "LOW"), make_finding(2, "HIGH", monthly_cost=8.0)]

    message = discord.alert_message(findings, [])

    assert "2 new problems" in message
    assert message.index("vol-2") < message.index("vol-1")
    assert "$8.00 a month" in message
    assert findings[0].finding_id in message
    assert "123456789012" not in message


def test_message_reports_failed_checks():
    message = discord.alert_message([], [CheckFailure("open-ssh", "us-east-1", "AccessDenied")])

    assert "1 check failed" in message
    assert "open-ssh in us-east-1: AccessDenied" in message
    assert "new problem" not in message


def test_no_message_when_there_is_nothing_to_say():
    assert discord.alert_message([], []) is None


def test_a_long_message_fits_and_says_what_is_left_out():
    findings = [make_finding(number) for number in range(200)]
    failures = [CheckFailure("idle-server", "us-east-1", "x" * 100) for _ in range(50)]

    message = discord.alert_message(findings, failures)

    assert len(message) <= 2000  # Discord's limit
    assert "200 new problems" in message
    assert "auditor list" in message
    assert "50 checks failed" in message


def test_very_long_names_still_fit():
    findings = [
        Finding("missing-tags", "LOW", "1", "us-east-1", "b" * 1000, "t" * 1000) for _ in range(5)
    ]
    failures = [CheckFailure("public-bucket", "global", "x" * 3000)]

    assert len(discord.alert_message(findings, failures)) <= 2000


def test_send_posts_json_without_pinging_anyone(monkeypatch):
    sent = []

    def fake_urlopen(request, timeout):
        sent.append(request)
        return io.BytesIO(b"")

    monkeypatch.setattr(discord.urllib.request, "urlopen", fake_urlopen)
    discord.send(WEBHOOK, "hello @everyone")

    body = json.loads(sent[0].data)
    assert body == {"content": "hello @everyone", "allowed_mentions": {"parse": []}}
    assert sent[0].full_url == WEBHOOK
    # Discord refuses Python's default name.
    assert "Python-urllib" not in sent[0].get_header("User-agent")


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.HTTPError(WEBHOOK, 404, "Not Found", {}, None),
        urllib.error.URLError(f"cannot reach {WEBHOOK}"),
        TimeoutError(),
    ],
)
def test_a_failed_send_never_reveals_the_webhook(monkeypatch, error):
    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(discord.urllib.request, "urlopen", broken)

    with pytest.raises(discord.DiscordError) as caught:
        discord.send(WEBHOOK, "hello")

    assert "secret-token" not in str(caught.value)
    assert caught.value.__suppress_context__


@pytest.mark.parametrize(
    "url",
    ["", "not-set", "http://discord.com/api/webhooks/1/x", "https://evil.example/api/webhooks/1"],
)
def test_refuses_anything_that_is_not_a_discord_webhook(url):
    with pytest.raises(discord.DiscordError, match="not a Discord webhook"):
        discord.send(url, "hello")
