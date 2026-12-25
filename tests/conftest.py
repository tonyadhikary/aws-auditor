from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws

from auditor import discord
from auditor.models import ScanContext, Settings

REGION = "us-east-1"
WEBHOOK = "https://discord.com/api/webhooks/1/secret-token"


@pytest.fixture(autouse=True)
def fake_aws(monkeypatch, tmp_path):
    """Replace AWS with a fake, and hide real credentials from every test."""
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with mock_aws():
        yield


@pytest.fixture
def ec2():
    return boto3.client("ec2", region_name=REGION)


@pytest.fixture
def make_context():
    def make(now=None, region=REGION, **settings):
        return ScanContext(
            session=boto3.Session(),
            account_id="123456789012",
            region=region,
            now=now or datetime.now(UTC),
            settings=Settings(**settings),
        )

    return make


@pytest.fixture
def make_table():
    def make(name, *keys):
        kinds = ["HASH", "RANGE"]
        return boto3.resource("dynamodb", region_name=REGION).create_table(
            TableName=name,
            KeySchema=[
                {"AttributeName": key, "KeyType": kind}
                for key, kind in zip(keys, kinds, strict=False)
            ],
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in keys],
            BillingMode="PAY_PER_REQUEST",
        )

    return make


@pytest.fixture
def messages(monkeypatch):
    """Collects Discord messages instead of sending them."""
    monkeypatch.setenv("WEBHOOK_PARAMETER", "/auditor/discord-webhook")
    boto3.client("ssm").put_parameter(
        Name="/auditor/discord-webhook", Value=WEBHOOK, Type="SecureString"
    )
    sent = []

    def fake_send(webhook, message):
        assert webhook == WEBHOOK
        sent.append(message)

    monkeypatch.setattr(discord, "send", fake_send)
    return sent
