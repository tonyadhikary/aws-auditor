import json

import boto3
import pytest
from botocore.exceptions import ClientError

from auditor.checks import s3 as s3_check
from auditor.checks.s3 import find_public_buckets
from auditor.models import CheckFailure

BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@pytest.fixture
def s3():
    client = boto3.client("s3")
    client.create_bucket(Bucket="my-bucket")
    return client


def make_public_by_policy(s3, bucket="my-bucket"):
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def test_private_bucket_is_fine(s3, make_context):
    assert find_public_buckets(make_context()) == []


def test_reports_a_public_policy(s3, make_context):
    make_public_by_policy(s3)

    findings = find_public_buckets(make_context())

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].resource_id == "my-bucket"
    assert "policy" in findings[0].title
    assert findings[0].fix is None


@pytest.mark.parametrize("acl", ["public-read", "authenticated-read"])
def test_reports_a_public_acl(s3, make_context, acl):
    s3.put_bucket_acl(Bucket="my-bucket", ACL=acl)

    findings = find_public_buckets(make_context())

    assert len(findings) == 1
    assert "ACL" in findings[0].title


def test_bucket_block_makes_it_private(s3, make_context):
    make_public_by_policy(s3)
    s3.put_bucket_acl(Bucket="my-bucket", ACL="public-read")
    s3.put_public_access_block(Bucket="my-bucket", PublicAccessBlockConfiguration=BLOCK_ALL)

    assert find_public_buckets(make_context()) == []


def test_account_block_makes_it_private(s3, make_context):
    make_public_by_policy(s3)
    boto3.client("s3control").put_public_access_block(
        AccountId="123456789012", PublicAccessBlockConfiguration=BLOCK_ALL
    )

    assert find_public_buckets(make_context()) == []


def test_blocking_only_new_policies_does_not_hide_an_old_one(s3, make_context):
    make_public_by_policy(s3)
    settings = {**BLOCK_ALL, "RestrictPublicBuckets": False}
    s3.put_public_access_block(Bucket="my-bucket", PublicAccessBlockConfiguration=settings)

    assert len(find_public_buckets(make_context())) == 1


def test_one_unreadable_bucket_does_not_hide_the_others(s3, make_context, monkeypatch):
    s3.create_bucket(Bucket="locked-bucket")
    make_public_by_policy(s3)
    original = s3_check._public_reasons

    def deny_locked_bucket(client, bucket, account_block):
        if bucket == "locked-bucket":
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketAcl")
        return original(client, bucket, account_block)

    monkeypatch.setattr(s3_check, "_public_reasons", deny_locked_bucket)

    results = find_public_buckets(make_context(region="global"))

    failures = [item for item in results if isinstance(item, CheckFailure)]
    assert len(results) == 2
    assert failures[0].reason == "AccessDenied for bucket locked-bucket"
