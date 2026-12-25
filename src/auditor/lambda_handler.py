"""The daily scan that runs on AWS Lambda."""

import os
from datetime import UTC, datetime

import boto3

from auditor import discord
from auditor.scanner import scan
from auditor.store import FindingStore


def handler(event, context) -> dict:
    try:
        return _scan_and_alert()
    except discord.DiscordError:
        raise  # Telling Discord about it would only fail again.
    except Exception as error:
        # Error messages can contain account details, so send only the kind of error.
        discord.send(
            _webhook(), f"**AWS auditor: the scan did not finish** ({type(error).__name__})"
        )
        raise


def _scan_and_alert() -> dict:
    started_at = datetime.now(UTC)
    store = FindingStore(boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"]))
    result = scan(boto3.Session(), os.environ["REGIONS"].split(","), now=started_at)

    needs_alert = store.save(result, started_at)
    message = discord.alert_message(needs_alert, result.failures)
    if message:
        discord.send(_webhook(), message)
        store.mark_alerted(needs_alert)

    summary = {
        "findings": len(result.findings),
        "alerted": len(needs_alert),
        "failed_checks": len(result.failures),
    }
    print(summary)
    return summary


def _webhook() -> str:
    reply = boto3.client("ssm").get_parameter(
        Name=os.environ["WEBHOOK_PARAMETER"], WithDecryption=True
    )
    return reply["Parameter"]["Value"].strip()
