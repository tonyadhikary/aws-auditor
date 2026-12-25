from datetime import UTC, datetime, timedelta

import boto3
import pytest

from auditor.checks.iam import find_old_access_keys


@pytest.fixture
def iam():
    return boto3.client("iam")


def in_days(days):
    return datetime.now(UTC) + timedelta(days=days)


def test_reports_an_old_active_key(iam, make_context):
    iam.create_user(UserName="bob")
    key_id = iam.create_access_key(UserName="bob")["AccessKey"]["AccessKeyId"]

    findings = find_old_access_keys(make_context(now=in_days(91.5), region="global"))

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].resource_id == f"bob/...{key_id[-4:]}"
    assert key_id not in str(findings[0])
    assert "91 days old" in findings[0].title
    assert findings[0].fix is None


@pytest.mark.parametrize(("days", "severity"), [(365.5, "MEDIUM"), (366.5, "HIGH")])
def test_a_key_over_a_year_old_is_high(iam, make_context, days, severity):
    iam.create_user(UserName="bob")
    iam.create_access_key(UserName="bob")

    findings = find_old_access_keys(make_context(now=in_days(days)))

    assert [finding.severity for finding in findings] == [severity]


def test_ignores_a_new_key(iam, make_context):
    iam.create_user(UserName="bob")
    iam.create_access_key(UserName="bob")

    assert find_old_access_keys(make_context(now=in_days(89))) == []


def test_ignores_a_disabled_key(iam, make_context):
    iam.create_user(UserName="bob")
    key_id = iam.create_access_key(UserName="bob")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="bob", AccessKeyId=key_id, Status="Inactive")

    assert find_old_access_keys(make_context(now=in_days(200))) == []


def test_checks_every_user(iam, make_context):
    for number in range(120):  # more than one page of users
        iam.create_user(UserName=f"user-{number:03}")
    iam.create_access_key(UserName="user-000")
    iam.create_access_key(UserName="user-119")

    findings = find_old_access_keys(make_context(now=in_days(100)))

    assert [finding.resource_id[:8] for finding in findings] == ["user-000", "user-119"]
