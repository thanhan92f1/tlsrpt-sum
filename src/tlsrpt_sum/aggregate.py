"""Deduplicate, filter and aggregate parsed reports."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from tlsrpt_sum.model import Diagnostic, Report


def failure_rate(successful: int, failed: int) -> float:
    """Failed sessions as a percentage of all sessions (0.0 when there are none)."""
    total = successful + failed
    return 100.0 * failed / total if total else 0.0


@dataclass
class PolicyRow:
    """Sessions for one policy domain, policy type and set of MX patterns."""

    policy_domain: str
    policy_type: str
    mx_hosts: tuple[str, ...]
    successful: int = 0
    failed: int = 0
    reports: int = 0

    @property
    def total(self) -> int:
        return self.successful + self.failed

    @property
    def failure_rate(self) -> float:
        return failure_rate(self.successful, self.failed)


@dataclass
class FailureRow:
    """Failed sessions for one domain, result type and receiving MX / IP."""

    policy_domain: str
    result_type: str
    receiving_mx_hostname: str | None
    receiving_ip: str | None
    sessions: int = 0
    reports: int = 0


@dataclass
class ReporterRow:
    """Reports and sessions per reporting organisation."""

    organization_name: str
    contact_info: str | None
    reports: int = 0
    successful: int = 0
    failed: int = 0

    @property
    def failure_rate(self) -> float:
        return failure_rate(self.successful, self.failed)


@dataclass
class Summary:
    """The aggregate of a set of reports."""

    reports: int = 0
    duplicates: int = 0
    filtered_out: int = 0
    successful: int = 0
    failed: int = 0
    start: datetime | None = None
    end: datetime | None = None
    policies: list[PolicyRow] = field(default_factory=list)
    failures: list[FailureRow] = field(default_factory=list)
    result_types: list[tuple[str, int]] = field(default_factory=list)
    reporters: list[ReporterRow] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.successful + self.failed

    @property
    def failure_rate(self) -> float:
        return failure_rate(self.successful, self.failed)

    def problems(self, threshold: float, min_sessions: int = 1) -> list[PolicyRow]:
        """Policy rows whose failure rate exceeds ``threshold`` percent.

        Rows with fewer than ``min_sessions`` sessions are ignored, so a single
        failed session out of two does not page anyone.
        """
        return [
            row
            for row in self.policies
            if row.total >= max(min_sessions, 1) and row.failure_rate > threshold
        ]


def deduplicate(reports: Iterable[Report]) -> tuple[list[Report], int, list[Diagnostic]]:
    """Drop repeated reports, keeping the first one seen.

    Reports are identified by organisation name and ``report-id``; RFC 8460
    requires the id to be unique per report, and the organisation name guards
    against two reporters that happen to pick the same id. Reports without an
    id cannot be matched and are always kept.
    """
    seen: dict[tuple[str, str], Report] = {}
    unique: list[Report] = []
    diagnostics: list[Diagnostic] = []
    duplicates = 0
    for report in reports:
        if report.report_id is None:
            unique.append(report)
            continue
        key = (report.organization_name.lower(), report.report_id)
        first = seen.get(key)
        if first is None:
            seen[key] = report
            unique.append(report)
            continue
        duplicates += 1
        if first != report:
            diagnostics.append(
                Diagnostic(
                    report.source,
                    f"same report-id as {first.source} but different contents; "
                    "keeping the first one",
                    report_id=report.report_id,
                )
            )
    return unique, duplicates, diagnostics


def in_period(report: Report, since: datetime | None, until: datetime | None) -> bool:
    """Whether the report's start-datetime falls in ``[since, until)``."""
    if since is None and until is None:
        return True
    if report.start is None:
        return False
    if since is not None and report.start < since:
        return False
    return not (until is not None and report.start >= until)


def summarize(
    reports: Sequence[Report],
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    domains: Iterable[str] = (),
) -> Summary:
    """Deduplicate, filter and aggregate ``reports``.

    ``domains`` restricts the policy rows (and the session totals) to those
    policy domains; reports are still counted when at least one of their
    policies matches.
    """
    wanted = {d.strip().rstrip(".").lower() for d in domains if d.strip()}
    unique, duplicates, diagnostics = deduplicate(reports)
    summary = Summary(duplicates=duplicates, diagnostics=diagnostics)

    policy_rows: dict[tuple[str, str, tuple[str, ...]], PolicyRow] = {}
    failure_rows: dict[tuple[str, str, str | None, str | None], FailureRow] = {}
    result_types: dict[str, int] = {}
    reporters: dict[str, ReporterRow] = {}

    for report in unique:
        if not in_period(report, since, until):
            summary.filtered_out += 1
            if report.start is None:
                summary.diagnostics.append(
                    Diagnostic(
                        report.source,
                        "no usable date-range; excluded by --since/--until",
                        report_id=report.report_id,
                    )
                )
            continue
        policies = [p for p in report.policies if not wanted or p.policy_domain in wanted]
        if wanted and not policies:
            summary.filtered_out += 1
            continue

        summary.reports += 1
        if report.start and (summary.start is None or report.start < summary.start):
            summary.start = report.start
        if report.end and (summary.end is None or report.end > summary.end):
            summary.end = report.end

        reporter = reporters.get(report.organization_name)
        if reporter is None:
            reporter = ReporterRow(report.organization_name, report.contact_info)
            reporters[report.organization_name] = reporter
        reporter.reports += 1

        counted_rows: set[int] = set()
        counted_failures: set[int] = set()
        for policy in policies:
            summary.successful += policy.successful
            summary.failed += policy.failed
            reporter.successful += policy.successful
            reporter.failed += policy.failed

            key = (policy.policy_domain, policy.policy_type, tuple(sorted(policy.mx_hosts)))
            row = policy_rows.get(key)
            if row is None:
                row = PolicyRow(*key)
                policy_rows[key] = row
            row.successful += policy.successful
            row.failed += policy.failed
            if id(row) not in counted_rows:
                row.reports += 1
                counted_rows.add(id(row))

            for detail in policy.failure_details:
                result_types[detail.result_type] = (
                    result_types.get(detail.result_type, 0) + detail.failed_session_count
                )
                fkey = (
                    policy.policy_domain,
                    detail.result_type,
                    detail.receiving_mx_hostname,
                    detail.receiving_ip,
                )
                frow = failure_rows.get(fkey)
                if frow is None:
                    frow = FailureRow(*fkey)
                    failure_rows[fkey] = frow
                frow.sessions += detail.failed_session_count
                if id(frow) not in counted_failures:
                    frow.reports += 1
                    counted_failures.add(id(frow))

    summary.policies = sorted(
        policy_rows.values(),
        key=lambda r: (-r.failure_rate, -r.failed, r.policy_domain, r.policy_type, r.mx_hosts),
    )
    summary.failures = sorted(
        failure_rows.values(),
        key=lambda r: (
            -r.sessions,
            r.policy_domain,
            r.result_type,
            r.receiving_mx_hostname or "",
            r.receiving_ip or "",
        ),
    )
    summary.result_types = sorted(result_types.items(), key=lambda kv: (-kv[1], kv[0]))
    summary.reporters = sorted(
        reporters.values(), key=lambda r: (-r.reports, r.organization_name.lower())
    )
    return summary
