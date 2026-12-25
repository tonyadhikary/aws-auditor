import boto3
import pytest

from auditor import discord, lambda_handler, scanner
from auditor.models import CheckFailure, Finding, ScanResult
from auditor.store import FindingStore

WEBHOOK = "https://discord.com/api/webhooks/1/secret-token"


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("TABLE_NAME", "findings")
    monkeypatch.setenv("WEBHOOK_PARAMETER", "/auditor/discord-webhook")
    monkeypatch.setenv("REGIONS", "us-east-1,ap-south-1")
    boto3.client("ssm").put_parameter(
        Name="/auditor/discord-webhook", Value=WEBHOOK, Type="SecureString"
    )
    return boto3.resource("dynamodb").create_table(
        TableName="findings",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


@pytest.fixture
def messages(monkeypatch):
    sent = []

    def fake_send(webhook, message):
        assert webhook == WEBHOOK
        sent.append(message)

    monkeypatch.setattr(discord, "send", fake_send)
    return sent


def test_scans_saves_and_alerts_once(ec2, table, messages):
    group = ec2.create_security_group(GroupName="web", Description="test")
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )

    first = lambda_handler.handler({}, None)
    second = lambda_handler.handler({}, None)

    assert first == {"findings": 1, "alerted": 1, "failed_checks": 0}
    assert second == {"findings": 1, "alerted": 0, "failed_checks": 0}
    assert len(messages) == 1
    assert "1 new problem" in messages[0]


def test_a_solved_problem_is_marked_resolved(ec2, table, messages):
    group = ec2.create_security_group(GroupName="web", Description="test")
    rule = {
        "GroupId": group["GroupId"],
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIp": "0.0.0.0/0",
    }
    ec2.authorize_security_group_ingress(**rule)
    lambda_handler.handler({}, None)
    ec2.revoke_security_group_ingress(**rule)
    lambda_handler.handler({}, None)

    assert [item["status"] for item in FindingStore(table).findings()] == ["RESOLVED"]


def test_reports_failed_checks(table, messages, monkeypatch):
    result = ScanResult(failures=[CheckFailure("open-ssh", "us-east-1", "AccessDenied")])
    monkeypatch.setattr(lambda_handler, "scan", lambda *args, **kwargs: result)

    assert lambda_handler.handler({}, None)["failed_checks"] == 1
    assert "1 check failed" in messages[0]


def test_a_lost_alert_is_sent_by_the_next_scan(table, messages, monkeypatch):
    finding = Finding("open-ssh", "HIGH", "1", "us-east-1", "sgr-1", "Open", scope="us-east-1")
    result = ScanResult(findings=[finding], completed={("open-ssh", "us-east-1")})
    monkeypatch.setattr(lambda_handler, "scan", lambda *args, **kwargs: result)
    working_send = discord.send

    def broken(webhook, message):
        raise discord.DiscordError("Discord replied with HTTP 500")

    monkeypatch.setattr(discord, "send", broken)
    with pytest.raises(discord.DiscordError):
        lambda_handler.handler({}, None)
    monkeypatch.setattr(discord, "send", working_send)
    lambda_handler.handler({}, None)

    assert len(messages) == 1
    assert "sgr-1" in messages[0]


def test_a_crash_is_reported_and_still_counts_as_an_error(table, messages, monkeypatch):
    def crash(*args, **kwargs):
        raise RuntimeError("private detail")

    monkeypatch.setattr(lambda_handler, "scan", crash)

    with pytest.raises(RuntimeError):
        lambda_handler.handler({}, None)

    assert "did not finish" in messages[0]
    assert "RuntimeError" in messages[0]
    assert "private detail" not in messages[0]


def test_every_finding_uses_its_checks_name(ec2, table, messages):
    """Resolving matches findings to checks by name, so the names must agree."""
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)
    iam = boto3.client("iam")
    iam.create_user(UserName="bob")
    iam.create_access_key(UserName="bob")
    boto3.client("s3").create_bucket(Bucket="public", ACL="public-read")
    from auditor.models import Settings

    settings = Settings(min_disk_age_days=0, max_key_age_days=0)
    result = scanner.scan(boto3.Session(), ["us-east-1"], settings)

    checks = {finding.check for finding in result.findings}
    assert checks == {"unattached-disk", "missing-tags", "old-access-key", "public-bucket"}
    for finding in result.findings:
        assert (finding.check, finding.scope) in result.completed
