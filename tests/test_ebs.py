from datetime import UTC, datetime, timedelta

import pytest

from auditor.checks.ebs import find_unattached_disks

REGION = "us-east-1"
ZONE = "us-east-1a"


def in_days(days):
    return datetime.now(UTC) + timedelta(days=days)


def test_reports_an_old_unattached_disk(ec2, make_context):
    volume = ec2.create_volume(AvailabilityZone=ZONE, Size=20, VolumeType="gp3")

    findings = find_unattached_disks(make_context(now=in_days(8)))

    assert len(findings) == 1
    assert findings[0].resource_id == volume["VolumeId"]
    assert findings[0].severity == "MEDIUM"
    assert findings[0].region == REGION
    assert "20 GiB gp3" in findings[0].title
    assert "snapshot" in findings[0].fix.lower()
    assert findings[0].monthly_cost == pytest.approx(1.60)  # 20 GiB at $0.08


def test_ignores_a_new_unattached_disk(ec2, make_context):
    ec2.create_volume(AvailabilityZone=ZONE, Size=20)

    assert find_unattached_disks(make_context(now=in_days(6))) == []


def test_age_limit_can_be_turned_off(ec2, make_context):
    ec2.create_volume(AvailabilityZone=ZONE, Size=1)

    findings = find_unattached_disks(make_context(now=in_days(0.01), min_disk_age_days=0))

    assert len(findings) == 1


def test_ignores_an_attached_disk(ec2, make_context):
    image = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1)
    assert ec2.describe_volumes()["Volumes"], "the instance should have a disk"

    assert find_unattached_disks(make_context(now=in_days(30))) == []


def test_reads_every_page_of_results(make_context, monkeypatch):
    def volume(volume_id):
        return {
            "VolumeId": volume_id,
            "Size": 1,
            "VolumeType": "gp3",
            "CreateTime": datetime(2026, 1, 1, tzinfo=UTC),
        }

    class TwoPages:
        def get_paginator(self, name):
            assert name == "describe_volumes"
            return self

        def paginate(self, **kwargs):
            yield {"Volumes": [volume("vol-1")]}
            yield {"Volumes": [volume("vol-2")]}

    context = make_context(now=datetime(2026, 2, 1, tzinfo=UTC))
    monkeypatch.setattr(context.session, "client", lambda *args, **kwargs: TwoPages())

    findings = find_unattached_disks(context)

    assert [finding.resource_id for finding in findings] == ["vol-1", "vol-2"]
