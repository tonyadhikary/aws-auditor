import boto3
import pytest

from auditor.checks.tags import find_untagged_buckets, find_untagged_ec2

ZONE = "us-east-1a"


def tags(**values):
    return [{"Key": key, "Value": value} for key, value in values.items()]


def create_disk(ec2, disk_tags=()):
    settings = {"AvailabilityZone": ZONE, "Size": 1}
    if disk_tags:
        settings["TagSpecifications"] = [{"ResourceType": "volume", "Tags": disk_tags}]
    return ec2.create_volume(**settings)["VolumeId"]


def test_reports_a_disk_without_tags(ec2, make_context):
    disk_id = create_disk(ec2)

    findings = find_untagged_ec2(make_context())

    assert len(findings) == 1
    assert findings[0].resource_id == disk_id
    assert findings[0].severity == "LOW"
    assert findings[0].title == "Disk is missing tags: Project, Owner"


@pytest.mark.parametrize("owner", [None, "", "  "], ids=["missing", "empty", "spaces"])
def test_names_only_the_missing_tag(ec2, make_context, owner):
    extra = {} if owner is None else {"Owner": owner}
    create_disk(ec2, tags(Project="demo", **extra))

    assert find_untagged_ec2(make_context())[0].title == "Disk is missing tags: Owner"


def test_ignores_a_fully_tagged_disk(ec2, make_context):
    create_disk(ec2, tags(Project="demo", Owner="me"))

    assert find_untagged_ec2(make_context()) == []


def test_reports_a_server_but_not_after_it_is_deleted(ec2, make_context):
    image = ec2.describe_images()["Images"][0]["ImageId"]
    reply = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1)
    server_id = reply["Instances"][0]["InstanceId"]
    assert server_id in [finding.resource_id for finding in find_untagged_ec2(make_context())]

    ec2.terminate_instances(InstanceIds=[server_id])

    assert server_id not in [finding.resource_id for finding in find_untagged_ec2(make_context())]


def test_required_tags_can_be_changed(ec2, make_context):
    create_disk(ec2, tags(Team="ops"))

    assert find_untagged_ec2(make_context(required_tags=("Team",))) == []


def test_buckets(make_context):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="untagged-bucket")
    s3.create_bucket(Bucket="tagged-bucket")
    s3.put_bucket_tagging(
        Bucket="tagged-bucket", Tagging={"TagSet": tags(Project="demo", Owner="me")}
    )

    findings = find_untagged_buckets(make_context(region="global"))

    assert [finding.resource_id for finding in findings] == ["untagged-bucket"]
    assert findings[0].title == "Bucket is missing tags: Project, Owner"
