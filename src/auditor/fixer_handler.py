"""Applies one approved fix. Runs on AWS Lambda, with its own narrow permissions."""

import os
import re
from datetime import UTC, datetime

import boto3

from auditor import discord
from auditor.action_log import ActionLog
from auditor.errors import short_reason
from auditor.fixes import FIXES, FixRun, Outcome, can_fix
from auditor.store import FindingStore

# Longer than the Lambda can run, so a second approval cannot overlap the first.
LEASE_SECONDS = 330


def handler(event: dict, context) -> dict:
    finding_id, approved_by = event.get("finding_id"), event.get("approved_by")
    # The caller sends only an ID. What to change always comes from the saved finding.
    if not isinstance(finding_id, str) or not re.fullmatch("[0-9a-f]{12}", finding_id):
        return _refused("That is not a finding ID")
    if not isinstance(approved_by, str) or not approved_by:
        return _refused("The request does not say who approved it")

    dynamodb = boto3.resource("dynamodb")
    store = FindingStore(dynamodb.Table(os.environ["TABLE_NAME"]))
    log = ActionLog(dynamodb.Table(os.environ["ACTIONS_TABLE_NAME"]))

    item = store.get(finding_id)
    if item is None:
        return _refused("There is no finding with that ID")
    if not can_fix(item):
        return _refused("This kind of finding has to be fixed by hand")
    claimed = store.claim(finding_id, datetime.now(UTC), LEASE_SECONDS)
    if claimed is None:
        status = store.get(finding_id)["status"]
        return _refused(f"This finding is {status}, so there is nothing to start")

    place = f"{item['resource_id']} in {item['region']}"
    log.add(finding_id, "APPROVED", approved_by, f"{item['title']}: {place}")
    outcome = _run_fix(
        claimed,
        log_change=lambda message, undo: log.add(
            finding_id, "CHANGING", approved_by, message, undo
        ),
        seconds_left=lambda: context.get_remaining_time_in_millis() / 1000,
    )
    event_name = "REFUSED" if outcome.status == "OPEN" else outcome.status
    log.add(finding_id, event_name, approved_by, outcome.message)
    store.finish(finding_id, outcome.status, datetime.now(UTC))

    try:
        discord.send(
            discord.saved_webhook(), f"**AWS auditor: fix {event_name}**\n{outcome.message}"
        )
    except Exception as error:
        # The fix is done and logged, so a lost message must not make it look like a failure.
        print(f"Could not send the Discord message: {type(error).__name__}")
    return {"status": outcome.status, "message": outcome.message}


def _run_fix(item: dict, log_change, seconds_left) -> Outcome:
    run = FixRun(
        ec2=boto3.client("ec2", region_name=item["region"]),
        resource_id=item["resource_id"],
        fix_id=item["fix_id"],
        log_change=log_change,
        seconds_left=seconds_left,
    )
    try:
        return FIXES[item["check"]].run(run)
    except Exception as error:
        # Error messages can contain account details, so keep only the kind of error.
        return Outcome(
            "FAILED",
            f"Stopped by {short_reason(error)} while fixing {item['resource_id']}. "
            "See `auditor history` for how far it got",
        )


def _refused(message: str) -> dict:
    return {"status": "REFUSED", "message": message}
