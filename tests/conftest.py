from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws

from auditor.models import ScanContext, Settings

REGION = "us-east-1"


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
