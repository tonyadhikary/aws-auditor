"""Finds resources with no label saying which project they belong to or who owns them."""

from botocore.exceptions import BotoCoreError, ClientError

from auditor.checks.s3 import list_buckets
from auditor.errors import none_if_missing, short_reason
from auditor.models import GLOBAL_CLIENT_REGION, CheckFailure, Finding, ScanContext

LIVE_STATES = ["pending", "running", "stopping", "stopped"]


def find_untagged_ec2(context: ScanContext) -> list[Finding]:
    ec2 = context.session.client("ec2", region_name=context.region)
    findings = []

    servers = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": LIVE_STATES}]
    )
    for page in servers:
        for group in page["Reservations"]:
            for server in group["Instances"]:
                findings += _check(context, "Server", server["InstanceId"], server.get("Tags", []))

    for page in ec2.get_paginator("describe_volumes").paginate():
        for disk in page["Volumes"]:
            findings += _check(context, "Disk", disk["VolumeId"], disk.get("Tags", []))
    return findings


def find_untagged_buckets(context: ScanContext) -> list[Finding | CheckFailure]:
    s3 = context.session.client("s3", region_name=GLOBAL_CLIENT_REGION)
    results = []
    for bucket in list_buckets(s3):
        name = bucket["Name"]
        try:
            reply = none_if_missing(s3.get_bucket_tagging, "NoSuchTagSet", Bucket=name)
        except (ClientError, BotoCoreError) as error:
            reason = f"{short_reason(error)} for bucket {name}"
            results.append(CheckFailure("missing-tags", context.region, reason))
            continue
        tags = reply["TagSet"] if reply else []
        results += _check(context, "Bucket", name, tags, bucket.get("BucketRegion"))
    return results


def _check(
    context: ScanContext, kind: str, resource_id: str, tags: list[dict], region: str | None = None
) -> list[Finding]:
    filled_in = {tag["Key"] for tag in tags if tag["Value"].strip()}
    missing = [name for name in context.settings.required_tags if name not in filled_in]
    if not missing:
        return []
    return [
        Finding(
            check="missing-tags",
            severity="LOW",
            account_id=context.account_id,
            region=region or context.region,
            resource_id=resource_id,
            title=f"{kind} is missing tags: {', '.join(missing)}",
        )
    ]
