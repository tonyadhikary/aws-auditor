import pytest
from botocore.exceptions import NoCredentialsError

from auditor import cli, scanner
from auditor.models import CheckFailure, Finding, ScanResult

ZONE = "us-east-1a"


def test_prints_findings_with_high_severity_first(ec2, capsys):
    ec2.create_volume(AvailabilityZone=ZONE, Size=100, VolumeType="gp3")
    group = ec2.create_security_group(GroupName="web", Description="test")
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )

    exit_code = cli.main(["scan", "--region", "us-east-1", "--min-disk-age-days", "0"])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert output.index("HIGH") < output.index("MEDIUM") < output.index("LOW")
    assert "3 problems found (1 high, 1 medium, 1 low)." in output
    assert "Estimated waste: about $8.00 a month." in output
    assert "123456789012" not in output


def test_clean_account(capsys):
    assert cli.main(["scan", "--region", "us-east-1"]) == 0
    assert "No problems found" in capsys.readouterr().out


def test_default_regions(monkeypatch):
    seen = []

    def fake_scan(session, regions, **settings):
        seen.extend(regions)
        return ScanResult()

    monkeypatch.setattr(cli, "scan", fake_scan)
    cli.main(["scan"])

    assert seen == ["us-east-1", "ap-south-1"]


def test_failed_check_is_never_shown_as_clean(monkeypatch, capsys):
    failure = CheckFailure(check="open-ssh", region="us-east-1", reason="UnauthorizedOperation")
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: ScanResult(failures=[failure]))

    exit_code = cli.main(["scan"])

    output = capsys.readouterr().out
    assert exit_code == 2
    assert "INCOMPLETE" in output
    assert "UnauthorizedOperation" in output
    assert "No problems found" not in output


def test_missing_credentials_give_a_clear_message(monkeypatch, capsys):
    def no_credentials(*args, **kwargs):
        raise NoCredentialsError()

    monkeypatch.setattr(cli, "scan", no_credentials)

    assert cli.main(["scan"]) == 2
    assert "Could not log in to AWS" in capsys.readouterr().err


def test_rejects_a_negative_disk_age():
    with pytest.raises(SystemExit):
        cli.main(["scan", "--min-disk-age-days", "-1"])


def test_real_checks_are_registered():
    assert set(scanner.REGIONAL_CHECKS) | set(scanner.GLOBAL_CHECKS) == {
        "unattached-disk",
        "open-ssh",
        "idle-server",
        "old-access-key",
        "public-bucket",
        "missing-tags",
    }


def test_unknown_cost_is_not_counted_as_free(monkeypatch, capsys):
    def disk(name, cost):
        return Finding(
            "unattached-disk", "MEDIUM", "123456789012", "x", name, "Disk", monthly_cost=cost
        )

    result = ScanResult(findings=[disk("vol-1", 5.0), disk("vol-2", None)])
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: result)

    cli.main(["scan"])

    output = capsys.readouterr().out
    assert "Cost: unknown" in output
    assert "Estimated waste: at least $5.00 a month." in output


def test_options_become_settings(monkeypatch):
    seen = {}

    def fake_scan(session, regions, settings):
        seen["settings"] = settings
        return ScanResult()

    monkeypatch.setattr(cli, "scan", fake_scan)
    cli.main(["scan", "--max-key-age-days", "30", "--required-tag", "Team"])

    assert seen["settings"].max_key_age_days == 30
    assert seen["settings"].required_tags == ("Team",)
    assert seen["settings"].min_disk_age_days == 7
