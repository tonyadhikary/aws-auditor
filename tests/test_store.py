from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from auditor.models import CheckFailure, Finding, ScanResult
from auditor.store import FindingStore

DAY_1 = datetime(2026, 1, 1, tzinfo=UTC)
DAY_2 = DAY_1 + timedelta(days=1)
DAY_3 = DAY_1 + timedelta(days=2)
DISK = Finding(
    check="unattached-disk",
    severity="MEDIUM",
    account_id="123456789012",
    region="us-east-1",
    resource_id="vol-1",
    title="Disk is not attached",
    fix="Snapshot, then delete",
    monthly_cost=8.0,
    scope="us-east-1",
)
DISK_CHECK = {("unattached-disk", "us-east-1")}


@pytest.fixture
def table(make_table):
    return make_table("findings", "id")


@pytest.fixture
def store(table):
    return FindingStore(table)


def found(*findings, completed=DISK_CHECK):
    return ScanResult(findings=list(findings), completed=set(completed))


def status(table, finding=DISK):
    return table.get_item(Key={"id": finding.finding_id})["Item"]["status"]


def test_saves_a_new_finding_and_asks_for_an_alert(store, table):
    assert store.save(found(DISK), DAY_1) == [DISK]

    saved = table.get_item(Key={"id": DISK.finding_id})["Item"]
    assert saved["status"] == "OPEN"
    assert saved["severity"] == "MEDIUM"
    assert saved["resource_id"] == "vol-1"
    assert float(saved["monthly_cost"]) == 8.0
    assert saved["first_seen"] == saved["last_seen"] == DAY_1.isoformat()
    assert "123456789012" not in str(saved)


def test_an_alerted_finding_is_not_alerted_again(store, table):
    store.save(found(DISK), DAY_1)
    store.mark_alerted([DISK])

    assert store.save(found(replace(DISK, title="Still not attached")), DAY_2) == []

    saved = table.get_item(Key={"id": DISK.finding_id})["Item"]
    assert saved["title"] == "Still not attached"
    assert saved["first_seen"] == DAY_1.isoformat()
    assert saved["last_seen"] == DAY_2.isoformat()


def test_an_alert_that_was_never_sent_is_tried_again(store):
    store.save(found(DISK), DAY_1)

    assert store.save(found(DISK), DAY_2) == [DISK]


def test_a_missing_finding_is_resolved_when_its_check_finished(store, table):
    store.save(found(DISK), DAY_1)
    store.save(found(), DAY_2)

    assert status(table) == "RESOLVED"


@pytest.mark.parametrize(
    "completed", [set(), {("unattached-disk", "ap-south-1")}, {("open-ssh", "us-east-1")}]
)
def test_a_finding_stays_open_when_its_check_did_not_finish(store, table, completed):
    store.save(found(DISK), DAY_1)
    store.save(found(completed=completed), DAY_2)

    assert status(table) == "OPEN"


def test_a_bucket_is_resolved_by_the_account_wide_check(store, table):
    bucket = replace(DISK, check="public-bucket", region="ap-south-1", scope="global")
    store.save(found(bucket), DAY_1)
    store.save(found(completed={("public-bucket", "global")}), DAY_2)

    assert status(table, bucket) == "RESOLVED"


@pytest.mark.parametrize("solved", ["RESOLVED", "FIXED"])
def test_a_solved_finding_that_returns_is_reopened_and_alerted(store, table, solved):
    store.save(found(DISK), DAY_1)
    store.mark_alerted([DISK])
    set_status(table, solved)

    assert store.save(found(DISK), DAY_3) == [DISK]
    assert status(table) == "OPEN"
    saved = table.get_item(Key={"id": DISK.finding_id})["Item"]
    assert saved["first_seen"] == DAY_3.isoformat()


def test_a_scan_does_not_interrupt_a_running_fix(store, table):
    store.save(found(DISK), DAY_1)
    store.mark_alerted([DISK])
    set_status(table, "FIXING")

    assert store.save(found(DISK), DAY_2) == []
    assert status(table) == "FIXING"
    store.save(found(), DAY_3)
    assert status(table) == "FIXING"


def test_lists_findings_and_the_last_scan(store):
    assert store.findings() == []
    assert store.last_scan() is None

    result = found(DISK)
    result.failures.append(CheckFailure("open-ssh", "us-east-1", "AccessDenied"))
    store.save(result, DAY_1)

    assert [item["resource_id"] for item in store.findings()] == ["vol-1"]
    last_scan = store.last_scan()
    assert last_scan["started_at"] == DAY_1.isoformat()
    assert last_scan["failures"] == ["open-ssh in us-east-1: AccessDenied"]


def test_saves_more_findings_than_fit_on_one_page(store):
    # DynamoDB returns at most 1 MB at a time.
    disks = [replace(DISK, resource_id=f"vol-{n}", title="x" * 90_000) for n in range(15)]
    store.save(found(*disks), DAY_1)
    store.mark_alerted(disks)

    assert len(store.findings()) == 15
    assert store.save(found(*disks), DAY_2) == []


def set_status(table, value):
    table.update_item(
        Key={"id": DISK.finding_id},
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": value},
    )


def test_a_scan_that_began_before_the_fix_does_not_reopen_it(store, table):
    store.save(found(DISK), DAY_1)
    store.mark_alerted([DISK])
    store.claim(DISK.finding_id, DAY_2, lease_seconds=60)
    store.finish(DISK.finding_id, "FIXED", DAY_2 + timedelta(minutes=5))

    assert store.save(found(DISK), DAY_2 + timedelta(minutes=1)) == []
    assert status(table) == "FIXED"
    assert store.save(found(DISK), DAY_3) == [DISK]  # it really came back


def test_only_one_fix_can_run_at_a_time(store, table):
    store.save(found(DISK), DAY_1)

    first = store.claim(DISK.finding_id, DAY_2, lease_seconds=60)
    second = store.claim(DISK.finding_id, DAY_2 + timedelta(seconds=30), lease_seconds=60)

    assert first["fix_id"]
    assert second is None
    assert status(table) == "FIXING"


def test_a_crashed_fix_can_be_resumed_after_its_lease_ends(store):
    store.save(found(DISK), DAY_1)
    first = store.claim(DISK.finding_id, DAY_2, lease_seconds=60)
    again = store.claim(DISK.finding_id, DAY_2 + timedelta(seconds=61), lease_seconds=60)

    assert again["fix_id"] == first["fix_id"]  # so it finds the snapshot it already made


def test_a_paused_fix_can_be_resumed_at_once(store):
    store.save(found(DISK), DAY_1)
    first = store.claim(DISK.finding_id, DAY_2, lease_seconds=60)
    store.finish(DISK.finding_id, "FIXING", DAY_2)

    assert store.claim(DISK.finding_id, DAY_2, lease_seconds=60)["fix_id"] == first["fix_id"]


def test_a_failed_fix_starts_over(store):
    store.save(found(DISK), DAY_1)
    first = store.claim(DISK.finding_id, DAY_2, lease_seconds=60)
    store.finish(DISK.finding_id, "FAILED", DAY_2)

    assert store.claim(DISK.finding_id, DAY_2, lease_seconds=60)["fix_id"] != first["fix_id"]


@pytest.mark.parametrize("solved", ["FIXED", "RESOLVED"])
def test_a_solved_finding_cannot_be_claimed(store, solved):
    store.save(found(DISK), DAY_1)
    store.finish(DISK.finding_id, solved, DAY_1)

    assert store.claim(DISK.finding_id, DAY_2, lease_seconds=60) is None


def test_an_unknown_finding_cannot_be_claimed(store):
    assert store.claim("000000000000", DAY_2, lease_seconds=60) is None
