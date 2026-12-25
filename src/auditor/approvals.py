"""Sends an approved fix to the fixer Lambda. Used by the command line and the dashboard."""

import json

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from auditor.action_log import ActionLog
from auditor.errors import short_reason
from auditor.store import FindingStore

# These match the names in the Terraform folder.
HOME_REGION = "us-east-1"
FIXER_NAME = "aws-auditor-fixer"


class NotStarted(Exception):
    """The fixer was never reached, so nothing changed."""


class LostContact(Exception):
    """The fixer may or may not have run. Only the action log can tell."""


def saved_findings() -> FindingStore:
    return FindingStore(_table("aws-auditor-findings"))


def action_log() -> ActionLog:
    return ActionLog(_table("aws-auditor-actions"))


def request_fix(finding_id: str) -> dict:
    """Returns the fixer's answer, with a "status" and a "message"."""
    # Never repeat the request by itself, and wait longer than the fixer can run.
    config = Config(read_timeout=330, retries={"total_max_attempts": 1})
    try:
        identity = boto3.client("sts", region_name=HOME_REGION).get_caller_identity()
        # Keep the user's name and leave out the account ID.
        request = {"finding_id": finding_id, "approved_by": identity["Arn"].split(":", 5)[-1]}
        fixer = boto3.client("lambda", region_name=HOME_REGION, config=config)
    except (ClientError, BotoCoreError) as error:
        raise NotStarted(short_reason(error)) from None
    try:
        reply = fixer.invoke(FunctionName=FIXER_NAME, Payload=json.dumps(request))
    except ClientError as error:
        raise NotStarted(short_reason(error)) from None
    except BotoCoreError as error:
        raise LostContact(short_reason(error)) from None
    if "FunctionError" in reply:
        raise LostContact("the fixer crashed")
    return json.loads(reply["Payload"].read())


def _table(name: str):
    return boto3.resource("dynamodb", region_name=HOME_REGION).Table(name)
