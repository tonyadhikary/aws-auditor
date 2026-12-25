"""The only two changes this project can make. Each one rechecks everything before it acts."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from auditor.checks.security_groups import is_only_ssh, is_open_ssh
from auditor.errors import none_if_missing

ALLOW_TAG = "auditor-allow-fix"
FIX_ID_TAG = "auditor-fix-id"
NOT_ALLOWED = f"Refused: tag it with {ALLOW_TAG}=true first, to allow the auditor to change it"
# If a fix is resumed after this long, the disk may have been used again, so take a new snapshot.
MAX_SNAPSHOT_AGE = timedelta(days=1)
WAIT_SECONDS = 5
STOP_WAITING_AT = 30  # seconds left before AWS stops the Lambda


@dataclass(frozen=True)
class Outcome:
    # FIXED: done and checked. RESOLVED: the problem was already gone. OPEN: refused, no change.
    # FIXING: waiting for AWS, approve again to continue. FAILED: something went wrong.
    status: str
    message: str


@dataclass(frozen=True)
class FixRun:
    ec2: object
    resource_id: str
    fix_id: str
    # Saves what is about to change, and how to undo it, before it changes.
    log_change: Callable[[str, str], None]
    seconds_left: Callable[[], float]


def fix_unattached_disk(run: FixRun) -> Outcome:
    disk = run.resource_id
    if stop := _reason_to_keep_disk(run):
        return stop

    snapshot = _usable_snapshot(run)
    if snapshot is None:
        snapshot = run.ec2.create_snapshot(
            VolumeId=disk,
            Description=f"Taken by aws-auditor before deleting {disk}",
            TagSpecifications=[
                {
                    "ResourceType": "snapshot",
                    "Tags": [
                        {"Key": "Project", "Value": "aws-auditor"},
                        {"Key": FIX_ID_TAG, "Value": run.fix_id},
                    ],
                }
            ],
        )
    snapshot_id = snapshot["SnapshotId"]

    state = _wait_for_snapshot(run, snapshot_id)
    if state == "pending":
        return Outcome(
            "FIXING",
            f"Snapshot {snapshot_id} is still being made and {disk} is untouched. "
            "Wait a few minutes, then approve it again to finish",
        )
    if state != "completed":
        return Outcome("FAILED", f"Snapshot {snapshot_id} ended as {state}, so {disk} was kept")

    # The snapshot can take a while, so check again that nobody started using the disk.
    if stop := _reason_to_keep_disk(run):
        return Outcome(stop.status, f"{stop.message}. Snapshot {snapshot_id} was made and kept")

    run.log_change(f"Deleting {disk}", f"Create a new disk from snapshot {snapshot_id}")
    run.ec2.delete_volume(VolumeId=disk)
    if (left := _find_disk(run)) and left["State"] != "deleting":
        return Outcome("FAILED", f"AWS accepted the request, but {disk} is still there")
    return Outcome(
        "FIXED",
        f"Deleted {disk}. Snapshot {snapshot_id} costs a little each month until you delete it",
    )


def fix_open_ssh(run: FixRun) -> Outcome:
    group_id, rule_id = run.resource_id.split("/")
    rule = _find_rule(run, rule_id)
    if rule is None or not is_open_ssh(rule):
        return Outcome("RESOLVED", f"Rule {rule_id} no longer opens SSH to everyone")
    if not is_only_ssh(rule):
        return Outcome("OPEN", f"Refused: rule {rule_id} now covers more than port 22")
    group = run.ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    if not _is_allowed(group):
        return Outcome("OPEN", NOT_ALLOWED)

    source = rule.get("CidrIpv4") or rule.get("CidrIpv6")
    run.log_change(
        f"Removing rule {rule_id} from {group_id}",
        f"Add an inbound rule to {group_id}: TCP port 22 from {source}, "
        f"description '{rule.get('Description', '')}'",
    )
    run.ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=[rule_id])
    if _find_rule(run, rule_id):
        return Outcome("FAILED", f"AWS accepted the request, but rule {rule_id} is still there")
    return Outcome("FIXED", f"Removed rule {rule_id} from {group_id}")


@dataclass(frozen=True)
class Fix:
    run: Callable[[FixRun], Outcome]
    # Shown to the person before they approve.
    explanation: str


# Only findings from these checks can ever be fixed.
FIXES = {
    "unattached-disk": Fix(
        fix_unattached_disk,
        "Take a snapshot of this disk, wait for it to finish, then delete the disk.\n"
        "The snapshot costs a little each month until you delete it.",
    ),
    "open-ssh": Fix(
        fix_open_ssh,
        "Remove this one firewall rule. Anyone who connects over SSH through it loses access.",
    ),
}


def can_fix(item: dict) -> bool:
    return item["check"] in FIXES and item["fix"] is not None


def _reason_to_keep_disk(run: FixRun) -> Outcome | None:
    disk = _find_disk(run)
    if disk is None or disk["State"] in {"deleting", "deleted"}:
        return Outcome("RESOLVED", f"{run.resource_id} is already deleted")
    if disk["State"] == "in-use":
        return Outcome("RESOLVED", f"{run.resource_id} is attached to a server, so it was kept")
    if disk["State"] != "available":
        return Outcome("OPEN", f"Refused: {run.resource_id} is in the state {disk['State']}")
    if not _is_allowed(disk):
        return Outcome("OPEN", NOT_ALLOWED)
    return None


def _find_disk(run: FixRun) -> dict | None:
    reply = none_if_missing(
        run.ec2.describe_volumes, "InvalidVolume.NotFound", VolumeIds=[run.resource_id]
    )
    return reply["Volumes"][0] if reply else None


def _usable_snapshot(run: FixRun) -> dict | None:
    """Find the snapshot from an earlier try at this same fix."""
    snapshots = run.ec2.describe_snapshots(
        OwnerIds=["self"],
        Filters=[
            {"Name": f"tag:{FIX_ID_TAG}", "Values": [run.fix_id]},
            {"Name": "volume-id", "Values": [run.resource_id]},
        ],
    )["Snapshots"]
    oldest_allowed = datetime.now(UTC) - MAX_SNAPSHOT_AGE
    return next((s for s in snapshots if s["StartTime"] > oldest_allowed), None)


def _wait_for_snapshot(run: FixRun, snapshot_id: str) -> str:
    while True:
        # A brand new snapshot can take a moment to appear.
        reply = none_if_missing(
            run.ec2.describe_snapshots, "InvalidSnapshot.NotFound", SnapshotIds=[snapshot_id]
        )
        state = reply["Snapshots"][0]["State"] if reply else "pending"
        if state != "pending" or run.seconds_left() < STOP_WAITING_AT:
            return state
        time.sleep(WAIT_SECONDS)


def _find_rule(run: FixRun, rule_id: str) -> dict | None:
    reply = none_if_missing(
        run.ec2.describe_security_group_rules,
        "InvalidSecurityGroupRuleId.NotFound",
        SecurityGroupRuleIds=[rule_id],
    )
    return next(iter(reply["SecurityGroupRules"]), None) if reply else None


def _is_allowed(resource: dict) -> bool:
    return {"Key": ALLOW_TAG, "Value": "true"} in resource.get("Tags", [])
