"""Finds access keys that have been in use for too long."""

from datetime import timedelta

from auditor.models import GLOBAL_CLIENT_REGION, Finding, ScanContext

HIGH_SEVERITY_AGE_DAYS = 365


def find_old_access_keys(context: ScanContext) -> list[Finding]:
    iam = context.session.client("iam", region_name=GLOBAL_CLIENT_REGION)
    created_before = context.now - timedelta(days=context.settings.max_key_age_days)

    findings = []
    for users in iam.get_paginator("list_users").paginate():
        for user in users["Users"]:
            name = user["UserName"]
            for keys in iam.get_paginator("list_access_keys").paginate(UserName=name):
                for key in keys["AccessKeyMetadata"]:
                    if key["Status"] != "Active" or key["CreateDate"] > created_before:
                        continue
                    age = (context.now - key["CreateDate"]).days
                    if age > HIGH_SEVERITY_AGE_DAYS:
                        severity = "HIGH"
                    else:
                        severity = "MEDIUM"
                    findings.append(
                        Finding(
                            check="old-access-key",
                            severity=severity,
                            account_id=context.account_id,
                            region=context.region,
                            # The last four characters are enough to tell a user's two keys apart.
                            resource_id=f"{name}/...{key['AccessKeyId'][-4:]}",
                            title=f"Access key is {age} days old",
                        )
                    )
    return findings
