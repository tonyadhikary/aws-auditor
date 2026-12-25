from datetime import UTC, datetime, timedelta

import boto3
import pytest

from auditor.checks.ec2 import find_idle_servers
from auditor.models import CheckFailure

MEGABYTE = 1024 * 1024
NOW = datetime.now(UTC) + timedelta(days=8)


@pytest.fixture
def server_id(ec2):
    image = ec2.describe_images()["Images"][0]["ImageId"]
    reply = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro")
    return reply["Instances"][0]["InstanceId"]


def record_week(server_id, cpu, network_mb):
    """Pretend the server behaved like this every day for the last 7 days."""
    cloudwatch = boto3.client("cloudwatch")
    values = {
        "CPUUtilization": cpu,
        "NetworkIn": network_mb * MEGABYTE / 2,
        "NetworkOut": network_mb * MEGABYTE / 2,
    }
    for day in range(7):
        cloudwatch.put_metric_data(
            Namespace="AWS/EC2",
            MetricData=[
                {
                    "MetricName": name,
                    "Dimensions": [{"Name": "InstanceId", "Value": server_id}],
                    "Timestamp": NOW - timedelta(days=day, hours=12),
                    "Value": value,
                }
                for name, value in values.items()
            ],
        )


def test_reports_an_idle_server(server_id, make_context):
    record_week(server_id, cpu=1.5, network_mb=2)

    findings = find_idle_servers(make_context(now=NOW))

    assert len(findings) == 1
    assert findings[0].resource_id == server_id
    assert findings[0].severity == "MEDIUM"
    assert "1.5% CPU" in findings[0].title
    assert findings[0].monthly_cost == pytest.approx(0.0104 * 730)
    assert findings[0].fix is None


@pytest.mark.parametrize(
    ("cpu", "network_mb"), [(40, 2), (1.5, 500)], ids=["busy CPU", "busy network"]
)
def test_ignores_a_busy_server(server_id, make_context, cpu, network_mb):
    record_week(server_id, cpu, network_mb)

    assert find_idle_servers(make_context(now=NOW)) == []


def test_ignores_a_recently_started_server(server_id, make_context):
    record_week(server_id, cpu=0, network_mb=0)

    assert find_idle_servers(make_context(now=datetime.now(UTC) + timedelta(days=6))) == []


def test_ignores_a_stopped_server(ec2, server_id, make_context):
    record_week(server_id, cpu=0, network_mb=0)
    ec2.stop_instances(InstanceIds=[server_id])

    assert find_idle_servers(make_context(now=NOW)) == []


def test_missing_measurements_are_a_failure_not_a_clean_result(server_id, make_context):
    results = find_idle_servers(make_context(now=NOW))

    assert len(results) == 1
    assert isinstance(results[0], CheckFailure)
    assert server_id in results[0].reason
