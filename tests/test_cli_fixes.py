import io
import json
from datetime import UTC, datetime

import boto3
import pytest
from botocore.exceptions import ReadTimeoutError

from auditor import cli
from auditor.action_log import ActionLog
from auditor.models import Finding, ScanResult
from auditor.store import FindingStore

DISK = Finding(
    "unattached-disk", "MEDIUM", "1", "us-east-1", "vol-1", "Disk is not attached", "Delete it"
)
KEY = Finding("old-access-key", "MEDIUM", "1", "global", "bob/...ABCD", "Old key")


@pytest.fixture
def saved(make_table):
    store = FindingStore(make_table("aws-auditor-findings", "id"))
    store.save(ScanResult(findings=[DISK, KEY]), datetime(2026, 1, 1, tzinfo=UTC))


@pytest.fixture
def calls(monkeypatch):
    """Replaces the fixer Lambda. Set calls.reply to choose what it returns."""
    real_client = boto3.client

    class Calls(list):
        reply = {"status": "FIXED", "message": "Deleted vol-1"}
        error = None

        def invoke(self, **kwargs):
            self.append(kwargs)
            if self.error:
                raise self.error
            payload = io.BytesIO(json.dumps(self.reply).encode())
            return {"StatusCode": 200, "Payload": payload}

    calls = Calls()
    monkeypatch.setattr(
        cli.boto3,
        "client",
        lambda service, **kw: calls if service == "lambda" else real_client(service, **kw),
    )
    return calls


def answer(monkeypatch, text):
    monkeypatch.setattr("builtins.input", lambda prompt: text)


def test_approve_shows_the_change_then_calls_the_fixer(saved, calls, monkeypatch, capsys):
    answer(monkeypatch, "yes")

    assert cli.main(["approve", DISK.finding_id]) == 0

    output = capsys.readouterr().out
    assert "vol-1" in output and "snapshot" in output and "Deleted vol-1" in output
    [call] = calls
    assert call["FunctionName"] == "aws-auditor-fixer"
    request = json.loads(call["Payload"])
    assert request["finding_id"] == DISK.finding_id
    assert request["approved_by"]


@pytest.mark.parametrize("text", ["", "y", "no", "Yes please"])
def test_anything_but_yes_changes_nothing(saved, calls, monkeypatch, capsys, text):
    answer(monkeypatch, text)

    assert cli.main(["approve", DISK.finding_id]) == 2
    assert calls == []
    assert "Nothing was changed" in capsys.readouterr().out


def test_approve_needs_a_person_at_the_keyboard(saved, calls, monkeypatch):
    def no_keyboard(prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", no_keyboard)

    assert cli.main(["approve", DISK.finding_id]) == 2
    assert calls == []


@pytest.mark.parametrize("finding_id", [KEY.finding_id, "000000000000", "last-scan"])
def test_approve_refuses_what_it_cannot_fix(saved, calls, monkeypatch, finding_id):
    answer(monkeypatch, "yes")

    assert cli.main(["approve", finding_id]) == 2
    assert calls == []


def test_an_unfinished_fix_is_not_reported_as_success(saved, calls, monkeypatch, capsys):
    answer(monkeypatch, "yes")
    calls.reply = {"status": "FAILED", "message": "AWS said no"}

    assert cli.main(["approve", DISK.finding_id]) == 2
    assert "AWS said no" in capsys.readouterr().out


def test_losing_contact_does_not_claim_nothing_happened(saved, calls, monkeypatch, capsys):
    answer(monkeypatch, "yes")
    calls.error = ReadTimeoutError(endpoint_url="x")

    assert cli.main(["approve", DISK.finding_id]) == 2
    assert "may still have run" in capsys.readouterr().err


def test_history_shows_every_step(make_table, capsys):
    log = ActionLog(make_table("aws-auditor-actions", "finding_id", "entry"))
    log.add(DISK.finding_id, "APPROVED", "tester", "vol-1 in us-east-1")
    log.add(DISK.finding_id, "CHANGING", "tester", "Deleting vol-1", undo="Restore snap-1")

    assert cli.main(["history"]) == 0

    output = capsys.readouterr().out
    assert output.index("APPROVED") < output.index("CHANGING")
    assert "Restore snap-1" in output and "tester" in output


def test_history_when_nothing_was_fixed(make_table, capsys):
    make_table("aws-auditor-actions", "finding_id", "entry")

    assert cli.main(["history"]) == 0
    assert "No fixes" in capsys.readouterr().out
