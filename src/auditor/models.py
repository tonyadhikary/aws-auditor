"""The data that checks, the scanner and the command line pass to each other."""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

import boto3

# Users and buckets are not tied to one region, but the AWS library still needs one to connect to.
GLOBAL_CLIENT_REGION = "us-east-1"

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
# The checks whose findings cost money.
WASTE_CHECKS = {"unattached-disk", "idle-server"}


@dataclass(frozen=True)
class Settings:
    """The limits that decide what counts as a problem."""

    min_disk_age_days: int = 7
    max_key_age_days: int = 90
    idle_days: int = 7
    idle_cpu_percent: float = 5
    idle_network_mb: float = 5  # per day, in and out together
    required_tags: tuple[str, ...] = ("Project", "Owner")


@dataclass(frozen=True)
class ScanContext:
    """Everything a check needs to look at one region."""

    session: boto3.Session
    account_id: str
    region: str
    now: datetime
    settings: Settings = Settings()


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
    # Estimated US dollars wasted each month, or None when it is unknown or does not apply.
    monthly_cost: float | None = None
    # Where the check ran: a region, or "global". A bucket has its own region, but its check
    # runs once for the whole account. The scanner fills this in.
    scope: str = ""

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

    def __str__(self) -> str:
        return f"{self.check} in {self.region}: {self.reason}"


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    failures: list[CheckFailure] = field(default_factory=list)
    # Each (check, scope) that finished. Only these can prove that a problem is gone.
    completed: set[tuple[str, str]] = field(default_factory=set)
