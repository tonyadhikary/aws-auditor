"""Runs every check in every region."""

from datetime import UTC, datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from auditor.checks.ebs import find_unattached_disks
from auditor.checks.security_groups import find_open_ssh
from auditor.models import CheckFailure, ScanContext, ScanResult

CHECKS = {
    "unattached-disk": find_unattached_disks,
    "open-ssh": find_open_ssh,
}


def scan(
    session: boto3.Session,
    regions: list[str],
    now: datetime | None = None,
    min_disk_age_days: int = 7,
) -> ScanResult:
    # This also proves the credentials work before any check runs.
    account_id = session.client("sts").get_caller_identity()["Account"]
    now = now or datetime.now(UTC)

    result = ScanResult()
    for region in regions:
        context = ScanContext(session, account_id, region, now, min_disk_age_days)
        for name, check in CHECKS.items():
            try:
                result.findings.extend(check(context))
            except (ClientError, BotoCoreError) as error:
                # Record the failure and keep going, so one problem does not hide the rest.
                result.failures.append(CheckFailure(name, region, short_reason(error)))
    return result


def short_reason(error: Exception) -> str:
    """AWS error messages can contain account details, so keep only the error code."""
    if isinstance(error, ClientError):
        return error.response["Error"]["Code"]
    return type(error).__name__
