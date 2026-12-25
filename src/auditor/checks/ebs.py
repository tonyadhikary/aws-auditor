"""Finds EBS disks that cost money but are not attached to any server."""

from datetime import timedelta

from auditor.models import Finding, ScanContext
from auditor.prices import disk_cost


def find_unattached_disks(context: ScanContext) -> list[Finding]:
    ec2 = context.session.client("ec2", region_name=context.region)
    # AWS does not say when a disk was detached, so age is measured from creation.
    created_before = context.now - timedelta(days=context.settings.min_disk_age_days)

    findings = []
    # AWS returns long lists in pages. A paginator fetches all of them.
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    )
    for page in pages:
        for volume in page["Volumes"]:
            if volume["CreateTime"] > created_before:
                continue
            findings.append(
                Finding(
                    check="unattached-disk",
                    severity="MEDIUM",
                    account_id=context.account_id,
                    region=context.region,
                    resource_id=volume["VolumeId"],
                    title=f"Disk is not attached ({volume['Size']} GiB {volume['VolumeType']})",
                    fix="Take a snapshot, then delete the disk",
                    monthly_cost=disk_cost(context.region, volume["VolumeType"], volume["Size"]),
                )
            )
    return findings
