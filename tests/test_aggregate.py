from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tlsrpt_sum.aggregate import deduplicate, failure_rate, in_period, summarize
from tlsrpt_sum.model import Report
from tlsrpt_sum.sources import load_reports

FIXTURES = Path(__file__).parent / "fixtures"
UTC = timezone.utc


def reports(*names: str) -> list[Report]:
    return load_reports([FIXTURES / name for name in names]).reports


A = "provider-a-2026-11-01.json"
B = "provider-b-2026-11-02.json"


def test_failure_rate() -> None:
    assert failure_rate(0, 0) == 0.0
    assert failure_rate(90, 10) == pytest.approx(10.0)
    assert failure_rate(0, 3) == pytest.approx(100.0)


def test_summary_of_two_reports() -> None:
    summary = summarize(reports(A, B))
    assert summary.reports == 2
    assert summary.duplicates == 0
    assert summary.successful == 2130
    assert summary.failed == 40
    assert summary.total == 2170
    assert summary.failure_rate == pytest.approx(100 * 40 / 2170)
    assert summary.start == datetime(2026, 11, 1, tzinfo=UTC)
    assert summary.end == datetime(2026, 11, 3, tzinfo=UTC)

    rows = [(r.policy_domain, r.policy_type, r.mx_hosts) for r in summary.policies]
    assert rows == [
        ("example.net", "tlsa", ("mail.example.net",)),
        ("example.com", "sts", ("mx1.example.com", "mx2.example.com")),
        ("example.org", "no-policy-found", ()),
    ]
    com = summary.policies[1]
    assert (com.successful, com.failed, com.reports) == (2000, 30, 2)
    assert com.failure_rate == pytest.approx(100 * 30 / 2030)

    assert summary.result_types == [
        ("certificate-expired", 20),
        ("starttls-not-supported", 10),
        ("tlsa-invalid", 10),
    ]
    first = summary.failures[0]
    assert (first.policy_domain, first.result_type, first.receiving_mx_hostname) == (
        "example.com",
        "certificate-expired",
        "mx2.example.com",
    )
    assert (first.receiving_ip, first.sessions, first.reports) == ("203.0.113.25", 20, 1)
    assert [r.organization_name for r in summary.reporters] == ["Mail Provider A", "Relay B"]
    relay = summary.reporters[1]
    assert (relay.reports, relay.successful, relay.failed) == (1, 930, 10)
    assert relay.failure_rate == pytest.approx(100 * 10 / 940)
    assert relay.contact_info == "mailto:tlsrpt@relay-b.example"


def test_duplicates_from_every_container_are_counted_once() -> None:
    summary = summarize(
        reports(A, "provider-a-2026-11-01.json.gz", "provider-a.eml", "inbox.mbox", B)
    )
    assert summary.reports == 2
    assert summary.duplicates == 4
    assert summary.diagnostics == []
    assert summary.total == 2170


def test_duplicate_with_different_contents_is_flagged() -> None:
    (original,) = reports(A)
    changed = dataclasses.replace(original, policies=(), source="changed.json")
    unique, duplicates, diagnostics = deduplicate([original, changed])
    assert unique == [original]
    assert duplicates == 1
    assert len(diagnostics) == 1
    assert diagnostics[0].source == "changed.json"
    assert "different contents" in diagnostics[0].message


def test_reports_without_id_are_kept() -> None:
    (original,) = reports(A)
    anonymous = dataclasses.replace(original, report_id=None)
    unique, duplicates, _ = deduplicate([anonymous, anonymous])
    assert len(unique) == 2
    assert duplicates == 0


def test_same_id_from_different_organisations_is_not_a_duplicate() -> None:
    (original,) = reports(A)
    other = dataclasses.replace(original, organization_name="Someone Else")
    unique, duplicates, _ = deduplicate([original, other])
    assert len(unique) == 2
    assert duplicates == 0


def test_period_filter() -> None:
    since = datetime(2026, 11, 2, tzinfo=UTC)
    summary = summarize(reports(A, B), since=since)
    assert summary.reports == 1
    assert summary.filtered_out == 1
    assert [r.organization_name for r in summary.reporters] == ["Relay B"]

    summary = summarize(reports(A, B), until=since)
    assert summary.reports == 1
    assert [r.organization_name for r in summary.reporters] == ["Mail Provider A"]


def test_period_filter_drops_reports_without_dates() -> None:
    (original,) = reports(A)
    undated = dataclasses.replace(original, start=None, report_id="undated")
    assert in_period(undated, None, None)
    assert not in_period(undated, datetime(2026, 1, 1, tzinfo=UTC), None)
    summary = summarize([undated], since=datetime(2026, 1, 1, tzinfo=UTC))
    assert summary.reports == 0
    assert summary.filtered_out == 1
    assert "no usable date-range" in summary.diagnostics[0].message


def test_domain_filter() -> None:
    summary = summarize(reports(A, B), domains=["Example.NET."])
    assert summary.reports == 1
    assert summary.filtered_out == 1
    assert [r.policy_domain for r in summary.policies] == ["example.net"]
    assert (summary.successful, summary.failed) == (90, 10)
    assert summary.result_types == [("tlsa-invalid", 10)]


def test_problems() -> None:
    summary = summarize(reports(A, B))
    assert [r.policy_domain for r in summary.problems(5.0)] == ["example.net"]
    assert [r.policy_domain for r in summary.problems(1.0)] == ["example.net", "example.com"]
    assert summary.problems(10.0) == []  # strictly greater than the threshold
    assert [r.policy_domain for r in summary.problems(1.0, min_sessions=200)] == ["example.com"]
    assert summary.problems(0.0, min_sessions=0) == summary.problems(0.0, min_sessions=1)


def test_malformed_report_still_counts() -> None:
    summary = summarize(reports("malformed.json"))
    assert summary.reports == 1
    assert summary.successful == 15
    assert [r.organization_name for r in summary.reporters] == ["Sloppy Reporter"]
    assert dict(summary.result_types) == {"certificate-host-mismatch": 4, "made-up-failure": 1}
