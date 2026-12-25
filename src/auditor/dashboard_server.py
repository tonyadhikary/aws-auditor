"""Serves the dashboard to a browser on this computer only.

The page shows private findings and can start fixes. Any website open in the same browser can try to
send requests here, so every request has to pass three checks:
- Host: the browser asked for this computer by its own address, not through another website's name.
- Origin: the request did not come from another website.
- Token: the request knows a random secret that is new each time the dashboard starts.
"""

import hmac
import json
import mimetypes
import re
import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from auditor import approvals
from auditor.errors import short_reason
from auditor.fixes import FIXES, can_fix
from auditor.models import WASTE_CHECKS

ADDRESS = "127.0.0.1"  # not reachable from other computers
PAGE_FOLDER = Path(__file__).parents[2] / "dashboard" / "dist" / "local"
MAX_REQUEST = 4096
HEADERS = {
    # The page may only load its own files, and no other page may show it inside a frame.
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def run(port: int) -> int:
    if not (PAGE_FOLDER / "index.html").exists():
        print(
            "The dashboard page has not been built yet. In the dashboard folder,", file=sys.stderr
        )
        print("run: npm install, then: npm run build", file=sys.stderr)
        return 2
    token = secrets.token_urlsafe(32)
    try:
        server = make_server(port, token, PAGE_FOLDER)
    except OSError:
        print(f"Port {port} is busy. Try: auditor dashboard --port 8766", file=sys.stderr)
        return 2
    # Browsers never send the part after "#", so the token stays out of requests and logs.
    address = f"http://{ADDRESS}:{server.server_port}/#token={token}"
    print(f"Dashboard: {address}")
    print("Keep this address private. Press Ctrl+C to stop.")
    webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
    return 0


def make_server(port: int, token: str, page_folder: Path) -> ThreadingHTTPServer:
    # Loading the files now means that no request can ever choose a path on this computer.
    files = {
        f"/{path.relative_to(page_folder).as_posix()}": path.read_bytes()
        for path in page_folder.rglob("*")
        if path.is_file()
    }
    files["/"] = files["/index.html"]

    class Handler(_Handler):
        pass

    Handler.token = token
    Handler.files = files
    return _Server((ADDRESS, port), Handler)


class _Server(ThreadingHTTPServer):
    # On Windows the default lets a second program share the port and receive our requests.
    allow_reuse_address = sys.platform != "win32"


class _Handler(BaseHTTPRequestHandler):
    token: str
    files: dict[str, bytes]

    def do_GET(self) -> None:
        if not self._is_from_this_computer():
            return self._send_error(403, "Refused")
        if self.path == "/api/dashboard":
            if not self._has_token():
                return self._send_error(403, "Open the dashboard with: auditor dashboard")
            return self._send_dashboard()
        content = self.files.get(self.path)
        if content is None:
            return self._send_error(404, "Not found")
        kind = mimetypes.guess_type(self.path)[0] or "text/html"
        # Windows can be set up to call JavaScript plain text, which browsers refuse to run.
        self._send(200, "text/javascript" if self.path.endswith(".js") else kind, content)

    def do_POST(self) -> None:
        # Read the request before refusing it, or some browsers never see the answer.
        body = self._read_body()
        if not self._is_from_this_computer() or not self._has_token():
            return self._send_error(403, "Open the dashboard with: auditor dashboard")
        if self.path != "/api/approve":
            return self._send_error(404, "Not found")
        finding_id = _finding_id(body)
        if self.headers.get("Content-Type") != "application/json" or finding_id is None:
            return self._send_error(400, "That is not a valid approval")
        try:
            self._send_json(200, approvals.request_fix(finding_id))
        except approvals.NotStarted as error:
            self._send_error(502, f"Could not start the fix: {error}. Nothing was changed")
        except approvals.LostContact as error:
            message = f"Lost contact with the fixer ({error}). It may still have run"
            self._send_error(502, f"{message}, so check the fix history")

    def _is_from_this_computer(self) -> bool:
        own_names = {f"{name}:{self.server.server_port}" for name in (ADDRESS, "localhost")}
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in own_names and (
            origin is None or origin in {f"http://{name}" for name in own_names}
        )

    def _has_token(self) -> bool:
        sent = self.headers.get("X-Auditor-Token", "")
        # compare_digest takes the same time however much of the token is right.
        return hmac.compare_digest(sent.encode(), self.token.encode())

    def _read_body(self) -> bytes | None:
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal():
            return None
        body = self.rfile.read(min(int(length), MAX_REQUEST * 16))
        return body if len(body) <= MAX_REQUEST else None

    def _send_dashboard(self) -> None:
        try:
            self._send_json(200, _dashboard_data())
        except (ClientError, BotoCoreError) as error:
            self._send_error(502, f"AWS replied with {short_reason(error)}")

    def _send_error(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _send_json(self, status: int, data: dict) -> None:
        self._send(status, "application/json", json.dumps(data).encode())

    def _send(self, status: int, kind: str, content: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *args) -> None:
        pass  # Do not fill the terminal with one line for each request.


def _finding_id(body: bytes | None) -> str | None:
    try:
        finding_id = json.loads(body or b"")["findingId"]
    except (ValueError, TypeError, KeyError):
        return None
    is_valid = isinstance(finding_id, str) and re.fullmatch("[0-9a-f]{12}", finding_id)
    return finding_id if is_valid else None


def _dashboard_data() -> dict:
    store = approvals.saved_findings()
    last_scan = store.last_scan()
    return {
        "findings": [_describe_finding(item) for item in store.findings()],
        "lastScan": last_scan
        and {"startedAt": last_scan["started_at"], "failures": last_scan["failures"]},
        "history": [_describe_entry(entry) for entry in approvals.action_log().entries()],
    }


def _describe_finding(item: dict) -> dict:
    cost = item["monthly_cost"]
    return {
        "id": item["id"],
        "check": item["check"],
        "severity": item["severity"],
        "region": item["region"],
        "resourceId": item["resource_id"],
        "title": item["title"],
        "status": item["status"],
        "firstSeen": item["first_seen"],
        "lastSeen": item["last_seen"],
        # Waste with no cost means "unknown", which is not the same as free.
        "isWaste": item["check"] in WASTE_CHECKS,
        "monthlyCost": None if cost is None else float(cost),
        "change": FIXES[item["check"]].explanation if can_fix(item) else None,
    }


def _describe_entry(entry: dict) -> dict:
    return {
        "id": entry["entry"],
        "findingId": entry["finding_id"],
        "time": entry["time"],
        "event": entry["event"],
        "approvedBy": entry["approved_by"],
        "message": entry["message"],
        "undo": entry["undo"],
    }
