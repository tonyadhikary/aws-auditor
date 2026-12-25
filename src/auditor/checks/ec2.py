"""Finds servers that run all day but do almost nothing."""

from datetime import timedelta

from auditor.models import CheckFailure, Finding, ScanContext
from auditor.prices import server_cost

ONE_DAY = 24 * 60 * 60
MEGABYTE = 1024 * 1024


def find_idle_servers(context: ScanContext) -> list[Finding | CheckFailure]:
    ec2 = context.session.client("ec2", region_name=context.region)
    cloudwatch = context.session.client("cloudwatch", region_name=context.region)
    settings = context.settings
    started_before = context.now - timedelta(days=settings.idle_days)

    results = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
    )
    servers = [
        server for page in pages for group in page["Reservations"] for server in group["Instances"]
    ]
    for server in servers:
        if server["LaunchTime"] > started_before:
            continue
        server_id = server["InstanceId"]
        cpu = _daily_average(cloudwatch, context, server_id, "CPUUtilization", "Average")
        bytes_in = _daily_average(cloudwatch, context, server_id, "NetworkIn", "Sum")
        bytes_out = _daily_average(cloudwatch, context, server_id, "NetworkOut", "Sum")
        if cpu is None or bytes_in is None or bytes_out is None:
            # Without measurements we cannot say the server is idle, or that it is fine.
            reason = f"no measurements for {server_id}"
            results.append(CheckFailure("idle-server", context.region, reason))
            continue

        network_mb = (bytes_in + bytes_out) / MEGABYTE
        if cpu >= settings.idle_cpu_percent or network_mb >= settings.idle_network_mb:
            continue
        server_type = server["InstanceType"]
        results.append(
            Finding(
                check="idle-server",
                severity="MEDIUM",
                account_id=context.account_id,
                region=context.region,
                resource_id=server_id,
                title=f"Server is idle ({server_type}, {cpu:.1f}% CPU, {network_mb:.1f} MB a day)",
                monthly_cost=_monthly_cost(context.region, server),
            )
        )
    return results


def _daily_average(cloudwatch, context, server_id, metric, statistic) -> float | None:
    """The average of one value per day, or None if AWS has no measurements."""
    reply = cloudwatch.get_metric_statistics(
        Namespace="AWS/EC2",
        MetricName=metric,
        Dimensions=[{"Name": "InstanceId", "Value": server_id}],
        StartTime=context.now - timedelta(days=context.settings.idle_days),
        EndTime=context.now,
        Period=ONE_DAY,
        Statistics=[statistic],
    )
    values = [point[statistic] for point in reply["Datapoints"]]
    return sum(values) / len(values) if values else None


def _monthly_cost(region: str, server: dict) -> float | None:
    is_plain_linux = server.get("PlatformDetails", "Linux/UNIX") == "Linux/UNIX"
    is_spot = server.get("InstanceLifecycle") == "spot"
    if not is_plain_linux or is_spot:
        return None  # These are priced differently, so do not guess.
    return server_cost(region, server["InstanceType"])
