"""Runs every check in every region."""

from dataclasses import replace
from datetime import UTC, datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from auditor.checks.ebs import find_unattached_disks
from auditor.checks.ec2 import find_idle_servers
from auditor.checks.iam import find_old_access_keys
from auditor.checks.s3 import find_public_buckets
from auditor.checks.security_groups import find_open_ssh
from auditor.checks.tags import find_untagged_buckets, find_untagged_ec2
from auditor.errors import short_reason
from auditor.models import (
    GLOBAL_CLIENT_REGION,
    CheckFailure,
    Finding,
    ScanContext,
    ScanResult,
    Settings,
)

# These look at one region at a time.
REGIONAL_CHECKS = {
    "unattached-disk": find_unattached_disks,
    "open-ssh": find_open_ssh,
    "idle-server": find_idle_servers,
    "missing-tags": find_untagged_ec2,
}

# Users and buckets are listed for the whole account, so these run once.
GLOBAL_CHECKS = {
    "old-access-key": find_old_access_keys,
    "public-bucket": find_public_buckets,
    "missing-tags": find_untagged_buckets,
}


def scan(
    session: boto3.Session,
    regions: list[str],
    settings: Settings | None = None,
    now: datetime | None = None,
) -> ScanResult:
    # This also proves the credentials work before any check runs.
    sts = session.client("sts", region_name=GLOBAL_CLIENT_REGION)
    account_id = sts.get_caller_identity()["Account"]
    settings = settings or Settings()
    now = now or datetime.now(UTC)

    result = ScanResult()
    for region in regions:
        context = ScanContext(session, account_id, region, now, settings)
        _run_checks(REGIONAL_CHECKS, context, result)
    context = ScanContext(session, account_id, "global", now, settings)
    _run_checks(GLOBAL_CHECKS, context, result)
    return result


def _run_checks(checks: dict, context: ScanContext, result: ScanResult) -> None:
    for name, check in checks.items():
        try:
            items = check(context)
        except (ClientError, BotoCoreError) as error:
            # Record the failure and keep going, so one problem does not hide the rest.
            result.failures.append(CheckFailure(name, context.region, short_reason(error)))
            continue
        # A check can also report that it could not read one bucket or server.
        failures = [item for item in items if isinstance(item, CheckFailure)]
        result.failures += failures
        result.findings += [
            replace(item, scope=context.region) for item in items if isinstance(item, Finding)
        ]
        if not failures:
            result.completed.add((name, context.region))
