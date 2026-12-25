from datetime import UTC, datetime

import boto3
import pytest
from botocore.exceptions import ClientError

from auditor import scanner
from auditor.models import CheckFailure, Finding

NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def no_global_checks(monkeypatch):
    monkeypatch.setattr(scanner, "GLOBAL_CHECKS", {})


def working_check(context):
    return [
        Finding(
            check="working",
            severity="LOW",
            account_id=context.account_id,
            region=context.region,
            resource_id="thing-1",
            title="A problem",
        )
    ]


def denied_check(context):
    error = {"Code": "UnauthorizedOperation", "Message": "secret account 123456789012"}
    raise ClientError({"Error": error}, "DescribeVolumes")


def test_runs_every_check_in_every_region(monkeypatch):
    monkeypatch.setattr(scanner, "REGIONAL_CHECKS", {"working": working_check})

    result = scanner.scan(boto3.Session(), ["us-east-1", "ap-south-1"], now=NOW)

    assert [finding.region for finding in result.findings] == ["us-east-1", "ap-south-1"]
    assert result.failures == []


def test_one_failed_check_does_not_stop_the_others(monkeypatch):
    monkeypatch.setattr(
        scanner, "REGIONAL_CHECKS", {"denied": denied_check, "working": working_check}
    )

    result = scanner.scan(boto3.Session(), ["us-east-1"], now=NOW)

    assert len(result.findings) == 1
    assert len(result.failures) == 1
    assert result.failures[0].check == "denied"
    assert result.failures[0].region == "us-east-1"
    assert result.failures[0].reason == "UnauthorizedOperation"


def test_finding_id_is_stable_and_differs_by_region(monkeypatch):
    monkeypatch.setattr(scanner, "REGIONAL_CHECKS", {"working": working_check})
    regions = ["us-east-1", "ap-south-1"]

    first = scanner.scan(boto3.Session(), regions, now=NOW).findings
    second = scanner.scan(boto3.Session(), regions, now=NOW).findings

    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    assert first[0].finding_id != first[1].finding_id


def test_global_checks_run_once(monkeypatch):
    monkeypatch.setattr(scanner, "REGIONAL_CHECKS", {})
    monkeypatch.setattr(scanner, "GLOBAL_CHECKS", {"working": working_check})

    result = scanner.scan(boto3.Session(), ["us-east-1", "ap-south-1"], now=NOW)

    assert [finding.region for finding in result.findings] == ["global"]


def test_separates_findings_from_partial_failures(monkeypatch):
    def partly_working_check(context):
        return [*working_check(context), CheckFailure("partial", context.region, "one failed")]

    monkeypatch.setattr(scanner, "REGIONAL_CHECKS", {"partial": partly_working_check})

    result = scanner.scan(boto3.Session(), ["us-east-1"], now=NOW)

    assert len(result.findings) == 1
    assert [failure.reason for failure in result.failures] == ["one failed"]


def test_records_which_checks_finished_and_where(monkeypatch):
    def partly_working_check(context):
        return [*working_check(context), CheckFailure("partial", context.region, "one failed")]

    monkeypatch.setattr(
        scanner,
        "REGIONAL_CHECKS",
        {"denied": denied_check, "partial": partly_working_check, "working": working_check},
    )
    monkeypatch.setattr(scanner, "GLOBAL_CHECKS", {"working": working_check})

    result = scanner.scan(boto3.Session(), ["us-east-1"], now=NOW)

    # A check that failed, even in part, has not proved that anything is gone.
    assert result.completed == {("working", "us-east-1"), ("working", "global")}
    assert [finding.scope for finding in result.findings] == ["us-east-1", "us-east-1", "global"]
