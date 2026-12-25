"""Remembers findings between scans, in a DynamoDB table."""

from datetime import datetime, timedelta
from decimal import Decimal
from uuid import uuid4

from botocore.exceptions import ClientError

from auditor.errors import short_reason
from auditor.models import Finding, ScanResult

LAST_SCAN_ID = "last-scan"
SOLVED = {"RESOLVED", "FIXED"}
# A finding in the "FIXING" state belongs to the fixer, so scans leave its state alone.
CAN_RESOLVE = {"OPEN", "FAILED"}


class FindingStore:
    def __init__(self, table):
        self._table = table

    def save(self, result: ScanResult, now: datetime) -> list[Finding]:
        """Save a scan and return the findings that still need an alert."""
        saved = {item["id"]: item for item in self.findings()}
        current = {finding.finding_id: finding for finding in result.findings}
        time = now.isoformat()

        needs_alert = []
        for finding_id, finding in current.items():
            old = saved.get(finding_id)
            if old and old.get("resolved_at", "") > time:
                continue  # It was solved after this scan began, so this scan's view is out of date.
            is_new = old is None or old["status"] in SOLVED
            changes = _details(finding) | {"last_seen": time}
            if is_new:
                # The alert stays pending until it is sent, so a Discord outage cannot lose it.
                changes |= {"status": "OPEN", "first_seen": time, "alert_pending": True}
            self._update(finding_id, changes)
            if is_new or old["alert_pending"]:
                needs_alert.append(finding)

        for finding_id, item in saved.items():
            check_finished = (item["check"], item["scope"]) in result.completed
            if finding_id not in current and check_finished and item["status"] in CAN_RESOLVE:
                self._update(
                    finding_id,
                    {"status": "RESOLVED", "resolved_at": time, "alert_pending": False},
                )

        failures = [str(failure) for failure in result.failures]
        self._table.put_item(Item={"id": LAST_SCAN_ID, "started_at": time, "failures": failures})
        return needs_alert

    def mark_alerted(self, findings: list[Finding]) -> None:
        for finding in findings:
            self._update(finding.finding_id, {"alert_pending": False})

    def findings(self) -> list[dict]:
        return [item for item in scan_all(self._table) if item["id"] != LAST_SCAN_ID]

    def get(self, finding_id: str) -> dict | None:
        return self._table.get_item(Key={"id": finding_id}, ConsistentRead=True).get("Item")

    def last_scan(self) -> dict | None:
        return self._table.get_item(Key={"id": LAST_SCAN_ID}).get("Item")

    def claim(self, finding_id: str, now: datetime, lease_seconds: int) -> dict | None:
        """Reserve a finding for one fix. Returns None if it is solved or already being fixed.

        If a fix crashes, its lease runs out and the same fix can be continued.
        """
        item = self.get(finding_id)
        if item is None or item["status"] not in CAN_RESOLVE | {"FIXING"}:
            return None
        fix_id = item["fix_id"] if item["status"] == "FIXING" else uuid4().hex
        try:
            # DynamoDB checks and writes in one step, so two approvals cannot both succeed.
            reply = self._table.update_item(
                Key={"id": finding_id},
                UpdateExpression="SET #status = :fixing, fix_id = :fix_id, fixing_until = :until",
                ConditionExpression="#status = :expected AND "
                "(attribute_not_exists(fixing_until) OR fixing_until <= :now)",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={
                    ":fixing": "FIXING",
                    ":fix_id": fix_id,
                    ":until": (now + timedelta(seconds=lease_seconds)).isoformat(),
                    ":expected": item["status"],
                    ":now": now.isoformat(),
                },
                ReturnValues="ALL_NEW",
            )
        except ClientError as error:
            if short_reason(error) == "ConditionalCheckFailedException":
                return None
            raise
        return reply["Attributes"]

    def finish(self, finding_id: str, status: str, now: datetime) -> None:
        # An empty lease means nobody is working on this finding.
        changes = {"status": status, "fixing_until": ""}
        if status in SOLVED:
            changes |= {"resolved_at": now.isoformat(), "alert_pending": False}
        self._update(finding_id, changes)

    def _update(self, finding_id: str, changes: dict) -> None:
        # Some of these names are reserved words in DynamoDB, so refer to all of them by number.
        names = {f"#{number}": name for number, name in enumerate(changes)}
        values = {f":{number}": value for number, value in enumerate(changes.values())}
        self._table.update_item(
            Key={"id": finding_id},
            UpdateExpression="SET " + ", ".join(f"#{n} = :{n}" for n in range(len(changes))),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )


def scan_all(table) -> list[dict]:
    """DynamoDB returns at most 1 MB at a time, so keep asking until there is no more."""
    items = []
    arguments = {"ConsistentRead": True}
    while True:
        page = table.scan(**arguments)
        items += page["Items"]
        if "LastEvaluatedKey" not in page:
            return items
        arguments["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _details(finding: Finding) -> dict:
    cost = finding.monthly_cost
    return {
        "check": finding.check,
        "severity": finding.severity,
        "region": finding.region,
        "scope": finding.scope,
        "resource_id": finding.resource_id,
        "title": finding.title,
        "fix": finding.fix,
        # DynamoDB does not accept Python's normal decimal numbers.
        "monthly_cost": None if cost is None else Decimal(str(cost)),
    }
