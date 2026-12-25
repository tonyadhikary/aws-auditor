"""The data that checks, the scanner and the command line pass to each other."""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

import boto3


@dataclass(frozen=True)
class ScanContext:
    """Everything a check needs to look at one region."""

    session: boto3.Session
    account_id: str
    region: str
    now: datetime
    min_disk_age_days: int = 7


@dataclass(frozen=True)
class Finding:
    """One problem found in the account."""

    check: str
    severity: str
    account_id: str
    region: str
    resource_id: str
    title: str
    # The suggested change, or None when the auditor should only report the problem.
    fix: str | None = None

    @property
    def finding_id(self) -> str:
        """The same problem always gets the same ID, so repeat scans can recognise it."""
        identity = "|".join([self.account_id, self.region, self.check, self.resource_id])
        return hashlib.sha256(identity.encode()).hexdigest()[:12]


@dataclass(frozen=True)
class CheckFailure:
    """A check that could not finish. Its region must not be treated as clean."""

    check: str
    region: str
    reason: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    failures: list[CheckFailure] = field(default_factory=list)
