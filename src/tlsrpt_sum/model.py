"""Data model for parsed TLS-RPT reports (RFC 8460, section 4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

POLICY_TYPES = frozenset({"sts", "tlsa", "no-policy-found"})

# RFC 8460, section 4.3 (negotiation, policy and general failures).
RESULT_TYPES = frozenset(
    {
        "starttls-not-supported",
        "certificate-host-mismatch",
        "certificate-expired",
        "certificate-not-trusted",
        "validation-failure",
        "tlsa-invalid",
        "dnssec-invalid",
        "dane-required",
        "sts-policy-fetch-error",
        "sts-policy-invalid",
        "sts-webpki-invalid",
    }
)


@dataclass(frozen=True)
class Diagnostic:
    """A problem found while reading or parsing an input.

    ``path`` points at the offending JSON member, for example
    ``policies[0].summary.total-failure-session-count``; it is empty for
    problems with the file or message as a whole.
    """

    source: str
    message: str
    path: str = ""
    report_id: str | None = None

    def __str__(self) -> str:
        where = self.source
        if self.report_id:
            where += f" [{self.report_id}]"
        if self.path:
            return f"{where}: {self.path}: {self.message}"
        return f"{where}: {self.message}"


@dataclass(frozen=True)
class FailureDetail:
    """One entry of ``failure-details``."""

    result_type: str
    failed_session_count: int
    sending_mta_ip: str | None = None
    receiving_mx_hostname: str | None = None
    receiving_mx_helo: str | None = None
    receiving_ip: str | None = None
    additional_information: str | None = None
    failure_reason_code: str | None = None


@dataclass(frozen=True)
class PolicyResult:
    """One entry of ``policies``: the policy that was applied and its results."""

    policy_type: str
    policy_domain: str
    successful: int
    failed: int
    policy_string: tuple[str, ...] = ()
    mx_hosts: tuple[str, ...] = ()
    failure_details: tuple[FailureDetail, ...] = ()

    @property
    def total(self) -> int:
        return self.successful + self.failed


@dataclass(frozen=True)
class Report:
    """A parsed aggregate report.

    ``source`` names the file (and attachment) the report came from and is
    ignored when comparing reports, so the same report read from two files
    compares equal.
    """

    organization_name: str
    report_id: str | None
    contact_info: str | None
    start: datetime | None
    end: datetime | None
    policies: tuple[PolicyResult, ...]
    source: str = field(default="", compare=False)

    @property
    def successful(self) -> int:
        return sum(p.successful for p in self.policies)

    @property
    def failed(self) -> int:
        return sum(p.failed for p in self.policies)
