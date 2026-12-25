"""The dashboard shows private findings and can start fixes, so other websites must not reach it."""

import http.client
import json
import threading
from datetime import UTC, datetime

import pytest

from auditor import approvals, cli, dashboard_server
from auditor.action_log import ActionLog
from auditor.models import CheckFailure, Finding, ScanResult
from auditor.store import FindingStore

TOKEN = "correct-token"
DISK = Finding(
    "unattached-disk", "MEDIUM", "123456789012", "us-east-1", "vol-1", "Disk", "Delete", 8.0
)
SERVER = Finding("idle-server", "MEDIUM", "123456789012", "us-east-1", "i-1", "Idle server")
DAY_1 = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def saved(make_table):
    store = FindingStore(make_table("aws-auditor-findings", "id"))
    failure = CheckFailure("open-ssh", "us-east-1", "AccessDenied")
    store.save(ScanResult(findings=[DISK, SERVER], failures=[failure]), DAY_1)
    log = ActionLog(make_table("aws-auditor-actions", "finding_id", "entry"))
    log.add(DISK.finding_id, "APPROVED", "user/tester", "vol-1", undo="Restore snap-1")


@pytest.fixture
def approved(monkeypatch):
    """Replaces the call to the fixer, and records what was approved."""
    calls = []

    def fake_request_fix(finding_id):
        calls.append(finding_id)
        return {"status": "FIXED", "message": "Deleted vol-1"}

    monkeypatch.setattr(approvals, "request_fix", fake_request_fix)
    return calls


@pytest.fixture
def request_page(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<title>dashboard</title>")
    (tmp_path / "assets" / "app.js").write_text("run()")
    (tmp_path.parent / "secret.txt").write_text("secret")
    server = dashboard_server.make_server(0, TOKEN, tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def send(method, path, body=None, headers=None, token=TOKEN):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=20)
        all_headers = {"Content-Type": "application/json"} if body is not None else {}
        if token:
            all_headers["X-Auditor-Token"] = token
        connection.request(method, path, body, all_headers | (headers or {}))
        reply = connection.getresponse()
        text = reply.read().decode()
        connection.close()
        return reply, text

    send.port = server.server_port
    send.address = server.server_address[0]
    yield send
    server.shutdown()
    server.server_close()


def approval(finding_id=DISK.finding_id):
    return json.dumps({"findingId": finding_id})


def test_listens_only_on_this_computer(request_page):
    assert request_page.address == "127.0.0.1"


def test_sends_everything_the_page_shows(saved, request_page):
    reply, text = request_page("GET", "/api/dashboard")

    assert reply.status == 200
    data = json.loads(text)
    disk = next(item for item in data["findings"] if item["resourceId"] == "vol-1")
    assert disk == {
        "id": DISK.finding_id,
        "check": "unattached-disk",
        "severity": "MEDIUM",
        "region": "us-east-1",
        "resourceId": "vol-1",
        "title": "Disk",
        "status": "OPEN",
        "firstSeen": DAY_1.isoformat(),
        "lastSeen": DAY_1.isoformat(),
        "isWaste": True,
        "monthlyCost": 8.0,
        "change": disk["change"],
    }
    assert "snapshot" in disk["change"]
    server = next(item for item in data["findings"] if item["resourceId"] == "i-1")
    assert server["isWaste"] and server["monthlyCost"] is None and server["change"] is None
    assert data["lastScan"] == {
        "startedAt": DAY_1.isoformat(),
        "failures": ["open-ssh in us-east-1: AccessDenied"],
    }
    [entry] = data["history"]
    assert entry["event"] == "APPROVED" and entry["undo"] == "Restore snap-1"
    assert "123456789012" not in text


def test_before_the_first_scan(make_table, request_page):
    make_table("aws-auditor-findings", "id")
    make_table("aws-auditor-actions", "finding_id", "entry")

    data = json.loads(request_page("GET", "/api/dashboard")[1])

    assert data == {"findings": [], "lastScan": None, "history": []}


def test_aws_errors_do_not_reveal_details(request_page):
    reply, text = request_page("GET", "/api/dashboard")

    assert reply.status == 502
    assert json.loads(text) == {"error": "AWS replied with ResourceNotFoundException"}


def test_approve_starts_the_fix(request_page, approved):
    reply, text = request_page("POST", "/api/approve", approval())

    assert reply.status == 200
    assert json.loads(text) == {"status": "FIXED", "message": "Deleted vol-1"}
    assert approved == [DISK.finding_id]


@pytest.mark.parametrize("token", [None, "", "wrong", "correct-tokeñ"])
def test_nothing_works_without_the_token(request_page, approved, token):
    headers = {"X-Auditor-Token": token.encode("latin-1")} if token else {}
    for method, path, body in [
        ("GET", "/api/dashboard", None),
        ("POST", "/api/approve", approval()),
    ]:
        reply, text = request_page(method, path, body, headers, token=None)
        assert reply.status == 403
        assert "vol-1" not in text
    assert approved == []


def test_token_in_the_address_is_not_accepted(request_page, approved):
    path = f"/api/approve?token={TOKEN}"
    assert request_page("POST", path, approval(), token=None)[0].status in {403, 404}
    assert approved == []


@pytest.mark.parametrize("host", ["evil.example", "evil.example:80", "127.0.0.1.evil.example"])
def test_other_host_names_are_refused(request_page, approved, host):
    """Stops a website that points its own name at this computer (DNS rebinding)."""
    for method, path, body in [("GET", "/", None), ("POST", "/api/approve", approval())]:
        assert request_page(method, path, body, {"Host": host})[0].status == 403
    assert approved == []


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:1"])
def test_requests_from_other_websites_are_refused(request_page, approved, origin):
    reply, _ = request_page("POST", "/api/approve", approval(), {"Origin": origin})

    assert reply.status == 403
    assert approved == []


def test_requests_from_the_dashboard_itself_are_allowed(request_page, approved):
    origin = {"Origin": f"http://127.0.0.1:{request_page.port}"}

    assert request_page("POST", "/api/approve", approval(), origin)[0].status == 200


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        ("not json", {}),
        ("[]", {}),
        ("{}", {}),
        ('{"findingId": 5}', {}),
        ('{"findingId": "last-scan"}', {}),
        (approval(), {"Content-Type": "text/plain"}),
        ("x" * 5000, {}),
    ],
)
def test_bad_approvals_are_refused(request_page, approved, body, headers):
    assert request_page("POST", "/api/approve", body, headers)[0].status == 400
    assert approved == []


def test_an_uncertain_result_is_reported_as_uncertain(request_page, monkeypatch):
    def lost(finding_id):
        raise approvals.LostContact("ReadTimeoutError")

    monkeypatch.setattr(approvals, "request_fix", lost)

    reply, text = request_page("POST", "/api/approve", approval())

    assert reply.status == 502
    assert "may still have run" in json.loads(text)["error"]


def test_serves_the_page_with_protective_headers(request_page):
    reply, text = request_page("GET", "/", token=None)

    assert reply.status == 200
    assert "dashboard" in text
    assert "frame-ancestors 'none'" in reply.getheader("Content-Security-Policy")
    assert reply.getheader("Cache-Control") == "no-store"
    assert reply.getheader("Access-Control-Allow-Origin") is None

    reply, text = request_page("GET", "/assets/app.js", token=None)
    assert (reply.status, text) == (200, "run()")
    assert "javascript" in reply.getheader("Content-Type")


@pytest.mark.parametrize(
    "path", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt", "/missing"]
)
def test_serves_no_other_files(request_page, path):
    reply, text = request_page("GET", path, token=None)

    assert reply.status == 404
    assert "secret" not in text


def test_command_opens_the_page_with_a_new_token(monkeypatch, tmp_path, capsys):
    opened = []
    (tmp_path / "index.html").write_text("page")
    monkeypatch.setattr(dashboard_server, "PAGE_FOLDER", tmp_path)
    monkeypatch.setattr(dashboard_server.webbrowser, "open", opened.append)

    def stop_at_once(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(dashboard_server.ThreadingHTTPServer, "serve_forever", stop_at_once)

    assert cli.main(["dashboard", "--port", "0"]) == 0
    assert cli.main(["dashboard", "--port", "0"]) == 0

    tokens = [address.split("#token=")[1] for address in opened]
    assert tokens[0] != tokens[1]
    assert all(len(token) >= 32 for token in tokens)
    # Anything after "#" stays in the browser and is never sent or logged.
    assert opened[0].startswith("http://127.0.0.1:")


def test_command_explains_a_missing_build(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(dashboard_server, "PAGE_FOLDER", tmp_path)

    assert cli.main(["dashboard"]) == 2
    assert "npm run build" in capsys.readouterr().err
