"""Finds S3 buckets that people outside the account can reach."""

from botocore.exceptions import BotoCoreError, ClientError

from auditor.errors import none_if_missing, short_reason
from auditor.models import GLOBAL_CLIENT_REGION, CheckFailure, Finding, ScanContext

NO_BLOCK = "NoSuchPublicAccessBlockConfiguration"
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    # "Authenticated users" means anyone with any AWS account, so it is public too.
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def list_buckets(s3) -> list[dict]:
    pages = s3.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000})
    return [bucket for page in pages for bucket in page.get("Buckets", [])]


def find_public_buckets(context: ScanContext) -> list[Finding | CheckFailure]:
    s3 = context.session.client("s3", region_name=GLOBAL_CLIENT_REGION)
    account_block = _block_settings(
        none_if_missing(
            context.session.client(
                "s3control", region_name=GLOBAL_CLIENT_REGION
            ).get_public_access_block,
            NO_BLOCK,
            AccountId=context.account_id,
        )
    )

    results = []
    for bucket in list_buckets(s3):
        name = bucket["Name"]
        try:
            reasons = _public_reasons(s3, name, account_block)
        except (ClientError, BotoCoreError) as error:
            # One locked bucket should not hide problems in the others.
            reason = f"{short_reason(error)} for bucket {name}"
            results.append(CheckFailure("public-bucket", context.region, reason))
            continue
        if reasons:
            results.append(
                Finding(
                    check="public-bucket",
                    severity="HIGH",
                    account_id=context.account_id,
                    region=bucket.get("BucketRegion", context.region),
                    resource_id=name,
                    title=f"Bucket is public through its {' and '.join(reasons)}",
                )
            )
    return results


def _public_reasons(s3, bucket: str, account_block: dict) -> list[str]:
    bucket_block = _block_settings(
        none_if_missing(s3.get_public_access_block, NO_BLOCK, Bucket=bucket)
    )

    def is_blocked(setting: str) -> bool:
        # Turning a block on for the bucket or for the whole account is enough.
        return bool(bucket_block.get(setting) or account_block.get(setting))

    reasons = []
    if not is_blocked("RestrictPublicBuckets"):
        policy = none_if_missing(s3.get_bucket_policy_status, "NoSuchBucketPolicy", Bucket=bucket)
        if policy and policy["PolicyStatus"]["IsPublic"]:
            reasons.append("policy")
    if not is_blocked("IgnorePublicAcls"):
        grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
        if any(grant["Grantee"].get("URI") in PUBLIC_GROUPS for grant in grants):
            reasons.append("ACL")
    return reasons


def _block_settings(reply: dict | None) -> dict:
    return reply["PublicAccessBlockConfiguration"] if reply else {}
