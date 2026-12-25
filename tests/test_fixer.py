"""The fixer is the only part that changes anything, so most of these tests are about refusing."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import boto3
import pytest
from botocore.exceptions import ClientError

from auditor import discord, fixer_handler, fixes
from auditor.action_log import ActionLog
from auditor.models import Settings
from auditor.scanner import scan
from auditor.store import FindingStore

ALLOW = [{"Key": "auditor-allow-fix", "Value": "true"}]
ZONE = "us-east-1a"
PLENTY_OF_TIME = SimpleNamespace(get_remaining_time_in_millis=lambda: 300_000)
NO_TIME = SimpleNamespace(get_remaining_time_in_millis=lambda: 1_000)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(fixes.time, "sleep", lambda seconds: None)


@pytest.fixture
def store(make_table, monkeypatch):
    monkeypatch.setenv("TABLE_NAME", "findings")
    return FindingStore(make_table("findings", "id"))


@pytest.fixture
def log(make_table, monkeypatch):
    monkeypatch.setenv("ACTIONS_TABLE_NAME", "actions")
    return ActionLog(make_table("actions", "finding_id", "entry"))


@pytest.fixture
def approve(store, log, messages):
    def run(finding_id, context=PLENTY_OF_TIME):
        return fixer_handler.handler({"finding_id": finding_id, "approved_by": "tester"}, context)

    return run


def make_disk(ec2, tags=ALLOW):
    options = {"TagSpecifications": [{"ResourceType": "volume", "Tags": tags}]} if tags else {}
    return ec2.create_volume(AvailabilityZone=ZONE, Size=1, VolumeType="gp3", **options)["VolumeId"]


def make_open_ssh(ec2, tags=ALLOW, ports=(22, 22)):
    group_id = ec2.create_security_group(GroupName="web", Description="test")["GroupId"]
    if tags:
        ec2.create_tags(Resources=[group_id], Tags=tags)
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": ports[0],
                "ToPort": ports[1],
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "temporary"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
        ],
    )
    return group_id


def save_scan(store, check):
    """Scan, save, and return the ID of the one finding from this check."""
    started_at = datetime.now(UTC) + timedelta(seconds=1)
    settings = Settings(min_disk_age_days=0)
    result = scan(boto3.Session(), ["us-east-1"], settings, now=started_at)
    store.save(result, started_at)
    [finding] = [finding for finding in result.findings if finding.check == check]
    return finding.finding_id


def disks(ec2):
    return [volume["VolumeId"] for volume in ec2.describe_volumes()["Volumes"]]


def snapshots(ec2):
    return ec2.describe_snapshots(Filters=[{"Name": "tag-key", "Values": ["auditor-fix-id"]}])[
        "Snapshots"
    ]


def inbound_ports(ec2, group_id):
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    return sorted(rule["FromPort"] for rule in group["IpPermissions"])


def patch_ec2(monkeypatch, **replacements):
    """Replace some EC2 calls that the fixer makes. Each replacement receives the real call."""
    real_client = boto3.client

    def client(service, **options):
        made = real_client(service, **options)
        if service == "ec2":
            for name, replacement in replacements.items():
                real = getattr(made, name)
                setattr(
                    made, name, lambda _r=replacement, _real=real, **kwargs: _r(_real, **kwargs)
                )
        return made

    monkeypatch.setattr(fixer_handler.boto3, "client", client)


def aws_error(code):
    def fail(real, **kwargs):
        raise ClientError({"Error": {"Code": code, "Message": "secret 123456789012"}}, "Call")

    return fail


# Disks


def test_disk_gets_a_snapshot_and_is_deleted(ec2, store, log, approve, messages):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")

    result = approve(finding_id)

    assert result["status"] == "FIXED"
    assert disks(ec2) == []
    [snapshot] = snapshots(ec2)
    assert snapshot["VolumeId"] == disk
    assert store.get(finding_id)["status"] == "FIXED"
    entries = log.entries()
    assert [entry["event"] for entry in entries] == ["APPROVED", "CHANGING", "FIXED"]
    assert all(entry["approved_by"] == "tester" for entry in entries)
    assert snapshot["SnapshotId"] in entries[1]["undo"]
    assert snapshot["SnapshotId"] in messages[0]


@pytest.mark.parametrize("tags", [None, [{"Key": "auditor-allow-fix", "Value": "false"}]])
def test_disk_without_the_tag_is_refused(ec2, store, log, approve, tags):
    disk = make_disk(ec2, tags)
    finding_id = save_scan(store, "unattached-disk")

    result = approve(finding_id)

    assert result["status"] == "OPEN"
    assert "auditor-allow-fix=true" in result["message"]
    assert disks(ec2) == [disk]
    assert snapshots(ec2) == []
    assert log.entries()[-1]["event"] == "REFUSED"


def test_disk_that_is_attached_again_is_left_alone(ec2, store, approve):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    attach(ec2, disk)

    assert approve(finding_id)["status"] == "RESOLVED"
    assert disk in disks(ec2)
    assert snapshots(ec2) == []


def test_disk_attached_while_its_snapshot_ran_is_left_alone(ec2, store, approve, monkeypatch):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")

    def snapshot_then_attach(real, **kwargs):
        reply = real(**kwargs)
        attach(ec2, disk)
        return reply

    patch_ec2(monkeypatch, create_snapshot=snapshot_then_attach)

    result = approve(finding_id)

    assert result["status"] == "RESOLVED"
    assert disk in disks(ec2)
    assert snapshots(ec2)[0]["SnapshotId"] in result["message"]  # it still costs money


def test_disk_that_is_already_gone(ec2, store, approve):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    ec2.delete_volume(VolumeId=disk)

    assert approve(finding_id)["status"] == "RESOLVED"


def test_disk_is_kept_when_the_snapshot_fails(ec2, store, log, approve, monkeypatch):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    patch_ec2(monkeypatch, describe_snapshots=with_snapshot_state("error"))

    assert approve(finding_id)["status"] == "FAILED"
    assert disks(ec2) == [disk]
    assert log.entries()[-1]["event"] == "FAILED"


def test_slow_snapshot_pauses_and_a_second_approval_finishes(ec2, store, log, approve, monkeypatch):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")

    with monkeypatch.context() as patch:
        patch_ec2(patch, describe_snapshots=with_snapshot_state("pending"))
        result = approve(finding_id, NO_TIME)
    assert result["status"] == "FIXING"
    assert "approve it again" in result["message"]
    assert disks(ec2) == [disk]

    assert approve(finding_id)["status"] == "FIXED"
    assert disks(ec2) == []
    assert len(snapshots(ec2)) == 1  # the first snapshot was used, not a second one


def test_an_old_paused_snapshot_is_not_trusted(ec2, store, approve, monkeypatch):
    """The disk may have been used since, so its latest data would be lost."""
    make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    with monkeypatch.context() as patch:
        patch_ec2(patch, describe_snapshots=with_snapshot_state("pending"))
        approve(finding_id, NO_TIME)

    def two_days_old(real, **kwargs):
        reply = real(**kwargs)
        if len(reply["Snapshots"]) == 1 and "Filters" in kwargs:
            reply["Snapshots"][0]["StartTime"] -= timedelta(days=2)
        return reply

    patch_ec2(monkeypatch, describe_snapshots=two_days_old)

    assert approve(finding_id)["status"] == "FIXED"
    assert len(snapshots(ec2)) == 2


def test_aws_refusing_the_delete_is_a_failure(ec2, store, approve, messages, monkeypatch):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    patch_ec2(monkeypatch, delete_volume=aws_error("UnauthorizedOperation"))

    result = approve(finding_id)

    assert result["status"] == "FAILED"
    assert "UnauthorizedOperation" in result["message"]
    assert "123456789012" not in str(result) + str(messages)
    assert disks(ec2) == [disk]
    assert store.get(finding_id)["status"] == "FAILED"


def test_success_is_checked_not_assumed(ec2, store, approve, monkeypatch):
    make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    patch_ec2(monkeypatch, delete_volume=lambda real, **kwargs: {})

    assert approve(finding_id)["status"] == "FAILED"


# SSH rules


def test_only_the_ssh_rule_is_removed(ec2, store, log, approve):
    group_id = make_open_ssh(ec2)
    finding_id = save_scan(store, "open-ssh")

    assert approve(finding_id)["status"] == "FIXED"
    assert inbound_ports(ec2, group_id) == [443]
    undo = log.entries()[1]["undo"]
    assert "0.0.0.0/0" in undo and group_id in undo


def test_untagged_group_is_refused(ec2, store, approve):
    group_id = make_open_ssh(ec2, tags=None)
    finding_id = save_scan(store, "open-ssh")

    assert approve(finding_id)["status"] == "OPEN"
    assert inbound_ports(ec2, group_id) == [22, 443]


def test_a_wider_rule_cannot_be_approved(ec2, store, approve):
    group_id = make_open_ssh(ec2, ports=(20, 25))
    finding_id = save_scan(store, "open-ssh")

    assert "by hand" in approve(finding_id)["message"]
    assert inbound_ports(ec2, group_id) == [20, 443]


@pytest.mark.parametrize(
    ("change", "expected"),
    [({"CidrIpv4": "10.0.0.0/8"}, "RESOLVED"), ({"FromPort": 0, "ToPort": 65535}, "OPEN")],
)
def test_a_rule_changed_since_the_scan_is_left_alone(
    ec2, store, approve, monkeypatch, change, expected
):
    group_id = make_open_ssh(ec2)
    finding_id = save_scan(store, "open-ssh")

    def changed(real, **kwargs):
        reply = real(**kwargs)
        reply["SecurityGroupRules"][0].update(change)
        return reply

    patch_ec2(monkeypatch, describe_security_group_rules=changed)

    assert approve(finding_id)["status"] == expected
    assert inbound_ports(ec2, group_id) == [22, 443]


def test_a_rule_that_is_already_gone(ec2, store, approve, monkeypatch):
    make_open_ssh(ec2)
    finding_id = save_scan(store, "open-ssh")
    patch_ec2(
        monkeypatch,
        describe_security_group_rules=aws_error("InvalidSecurityGroupRuleId.NotFound"),
    )

    assert approve(finding_id)["status"] == "RESOLVED"


# Requests


def test_report_only_findings_cannot_be_approved(ec2, store, approve):
    make_disk(ec2)
    result = approve(save_scan(store, "missing-tags"))

    assert result["status"] == "REFUSED"
    assert "by hand" in result["message"]


def test_a_second_approval_after_the_fix_does_nothing(ec2, store, log, approve):
    make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    approve(finding_id)
    before = len(log.entries())

    result = approve(finding_id)

    assert result["status"] == "REFUSED"
    assert "FIXED" in result["message"]
    assert len(log.entries()) == before


def test_a_fix_that_is_already_running_is_not_started_twice(ec2, store, approve):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")
    store.claim(finding_id, datetime.now(UTC), lease_seconds=300)

    assert approve(finding_id)["status"] == "REFUSED"
    assert disks(ec2) == [disk]


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"finding_id": "last-scan", "approved_by": "tester"},
        {"finding_id": "000000000000", "approved_by": "tester"},
        {"finding_id": 5, "approved_by": "tester"},
        {"finding_id": "000000000000"},
        {"finding_id": "000000000000", "approved_by": ""},
    ],
)
def test_bad_requests_are_refused(store, log, messages, event):
    assert fixer_handler.handler(event, PLENTY_OF_TIME)["status"] == "REFUSED"


def test_nothing_changes_when_the_log_cannot_be_written(ec2, store, approve, monkeypatch):
    disk = make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")

    def broken(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr(ActionLog, "add", broken)

    with pytest.raises(RuntimeError):
        approve(finding_id)
    assert disks(ec2) == [disk]
    assert snapshots(ec2) == []


def test_a_discord_outage_does_not_undo_or_hide_the_result(ec2, store, approve, monkeypatch):
    make_disk(ec2)
    finding_id = save_scan(store, "unattached-disk")

    def broken(webhook, message):
        raise discord.DiscordError("down")

    monkeypatch.setattr(discord, "send", broken)

    assert approve(finding_id)["status"] == "FIXED"
    assert store.get(finding_id)["status"] == "FIXED"


def test_log_entries_cannot_be_overwritten(log, monkeypatch):
    monkeypatch.setattr("auditor.action_log._entry_key", lambda now: "same")
    log.add("000000000000", "APPROVED", "tester", "first")

    with pytest.raises(ClientError):
        log.add("000000000000", "APPROVED", "tester", "second")
    assert [entry["message"] for entry in log.entries()] == ["first"]


def attach(ec2, disk):
    image = ec2.describe_images()["Images"][0]["ImageId"]
    server = ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, Placement={"AvailabilityZone": ZONE}
    )["Instances"][0]["InstanceId"]
    ec2.attach_volume(VolumeId=disk, InstanceId=server, Device="/dev/sdf")


def with_snapshot_state(state):
    def describe(real, **kwargs):
        reply = real(**kwargs)
        for snapshot in reply["Snapshots"]:
            snapshot["State"] = state
        return reply

    return describe
