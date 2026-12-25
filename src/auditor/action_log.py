"""A record of every fix that was approved, and what happened."""

from datetime import UTC, datetime
from uuid import uuid4

from auditor.store import scan_all


class ActionLog:
    def __init__(self, table):
        self._table = table

    def add(
        self, finding_id: str, event: str, approved_by: str, message: str, undo: str | None = None
    ) -> None:
        now = datetime.now(UTC)
        self._table.put_item(
            Item={
                "finding_id": finding_id,
                "entry": _entry_key(now),
                "time": now.isoformat(),
                "event": event,
                "approved_by": approved_by,
                "message": message,
                "undo": undo,
            },
            # Refuse to replace an entry that already exists.
            ConditionExpression="attribute_not_exists(finding_id)",
        )

    def entries(self) -> list[dict]:
        return sorted(scan_all(self._table), key=lambda entry: entry["entry"])


def _entry_key(now: datetime) -> str:
    return f"{now:%Y-%m-%dT%H:%M:%S.%f}-{uuid4().hex[:8]}"
