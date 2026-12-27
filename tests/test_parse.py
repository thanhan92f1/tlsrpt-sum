from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from tlsrpt_sum.model import Diagnostic
from tlsrpt_sum.parse import (
    DateParseError,
    is_date_only,
    parse_datetime,
    parse_report,
    parse_report_bytes,
)

FIXTURES = Path(__file__).parent / "fixtures"
UTC = timezone.utc


def load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def messages(diagnostics: list[Diagnostic]) -> list[str]:
    return [f"{d.path}: {d.message}" for d in diagnostics]


@pytest.mark.parametrize(
    ("text", "expected", "exact"),
    [
        ("2026-11-01T00:00:00Z", datetime(2026, 11, 1, tzinfo=UTC), True),
        ("2026-11-01t00:00:00z", datetime(2026, 11, 1, tzinfo=UTC), True),
        ("2026-11-01T07:00:00+07:00", datetime(2026, 11, 1, tzinfo=UTC), True),
        ("2026-11-01T07:00:00+0700", datetime(2026, 11, 1, tzinfo=UTC), True),
        ("2026-10-31T19:00:00-05:00", datetime(2026, 11, 1, tzinfo=UTC), True),
        (
            "2026-11-01T00:00:00.1234567Z",
            datetime(2026, 11, 1, 0, 0, 0, 123456, tzinfo=UTC),
            True,
        ),
        ("2026-11-01T00:00:00.5Z", datetime(2026, 11, 1, 0, 0, 0, 500000, tzinfo=UTC), True),
        ("2016-12-31T23:59:60Z", datetime(2017, 1, 1, tzinfo=UTC), True),
        ("2026-11-01 12:30:00", datetime(2026, 11, 1, 12, 30, tzinfo=UTC), False),
        ("2026-11-01", datetime(2026, 11, 1, tzinfo=UTC), False),
    ],
)
def test_parse_datetime(text: str, expected: datetime, exact: bool) -> None:
    value, was_exact = parse_datetime(text)
    assert value == expected
    assert value.utcoffset() == timedelta(0)
    assert was_exact is exact


@pytest.mark.parametrize(
    "text",
    [
        "",
        "yesterday",
        "2026-13-01T00:00:00Z",
        "2026-02-30",
        "2026-11-01T00:00:00+24:00",
        "1730419200",
    ],
)
def test_parse_datetime_rejects(text: str) -> None:
    with pytest.raises(DateParseError):
        parse_datetime(text)


def test_is_date_only() -> None:
    assert is_date_only("2026-11-01")
    assert not is_date_only("2026-11-01T00:00:00Z")
    assert not is_date_only("tomorrow")


def test_parse_complete_report() -> None:
    report, diagnostics = parse_report(load("provider-a-2026-11-01.json"), "a.json")
    assert diagnostics == []
    assert report is not None
    assert report.organization_name == "Mail Provider A"
    assert report.report_id == "2026-11-01T00:00:00Z_example.com"
    assert report.contact_info == "smtp-tls-reporting@provider-a.example"
    assert report.start == datetime(2026, 11, 1, tzinfo=UTC)
    assert report.end == datetime(2026, 11, 1, 23, 59, 59, tzinfo=UTC)
    assert report.source == "a.json"
    assert report.successful == 1200
    assert report.failed == 30

    (policy,) = report.policies
    assert policy.policy_type == "sts"
    assert policy.policy_domain == "example.com"
    assert policy.mx_hosts == ("mx1.example.com", "mx2.example.com")
    assert policy.policy_string[1] == "mode: enforce"
    assert policy.total == 1230

    expired, starttls = policy.failure_details
    assert expired.result_type == "certificate-expired"
    assert expired.failed_session_count == 20
    assert expired.receiving_mx_hostname == "mx2.example.com"  # trailing dot removed
    assert expired.receiving_ip == "203.0.113.25"
    assert expired.sending_mta_ip == "198.51.100.10"
    assert starttls.failure_reason_code == "421 4.7.0 TLS not available"
    assert starttls.additional_information == "https://provider-a.example/tlsrpt/help"


def test_parse_multiple_policy_types() -> None:
    report, diagnostics = parse_report(load("provider-b-2026-11-02.json"))
    assert diagnostics == []
    assert report is not None
    sts, tlsa, none = report.policies
    assert sts.policy_type == "sts"
    assert tlsa.policy_type == "tlsa"
    assert tlsa.mx_hosts == ("mail.example.net",)  # a bare string is accepted
    assert tlsa.failure_details[0].receiving_ip == "2001:db8::53"  # normalised
    assert tlsa.failure_details[0].sending_mta_ip == "2001:db8::25"
    assert none.policy_type == "no-policy-found"
    assert none.policy_string == ()
    assert none.mx_hosts == ()


def test_parse_malformed_report_collects_warnings() -> None:
    report, diagnostics = parse_report(load("malformed.json"), "bad.json")
    assert report is not None
    found = "\n".join(messages(diagnostics))
    assert all(d.source == "bad.json" and d.report_id == "sloppy-1" for d in diagnostics)

    assert ': missing required member "contact-info"' in found
    assert "date-range.start-datetime: '2026-11-03 00:00:00' has no time zone offset" in found
    assert "date-range.end-datetime: not an RFC 3339 date-time: 'yesterday'" in found
    assert 'policies[0].policy: missing "policy-string" for a sts policy' in found
    assert "policies[0].policy.mx-host[1]: expected a string, got number" in found
    assert "total-successful-session-count: expected an integer, got the string '15'" in found
    assert "total-failure-session-count: negative count -3" in found
    assert "failure-details[0].receiving-ip: not an IP address: 'not-an-ip'" in found
    assert 'failure-details[1]: missing required member "failed-session-count"' in found
    assert "failure-details[2]: expected an object, got string" in found
    assert "failure-details[3].failed-session-count: expected an integer, got 1.0" in found
    assert "failure-details[3].result-type: unknown result type 'made-up-failure'" in found
    assert "failure-details add up to 5 sessions but total-failure-session-count is 0" in found
    assert 'policies[1]: missing required member "policy"; skipping this entry' in found
    assert "policies[2].policy.policy-type: unknown policy type 'carrier-pigeon'" in found
    assert "policies[2].summary: expected an object, got array" in found

    assert report.contact_info is None
    assert report.start == datetime(2026, 11, 3, tzinfo=UTC)
    assert report.end is None
    first, second = report.policies
    assert first.policy_type == "sts"
    assert first.policy_domain == "example.com"
    assert first.mx_hosts == ("mx1.example.com",)
    assert (first.successful, first.failed) == (15, 0)
    assert [d.result_type for d in first.failure_details] == [
        "certificate-host-mismatch",
        "made-up-failure",
    ]
    assert first.failure_details[0].receiving_ip == "not-an-ip"
    assert second.policy_type == "carrier-pigeon"
    assert second.policy_string == ("single string",)
    assert (second.successful, second.failed) == (0, 0)


def test_parse_rejects_non_object() -> None:
    report, diagnostics = parse_report(["not", "a", "report"], "x")
    assert report is None
    assert messages(diagnostics) == [": a report must be a JSON object, got array"]


def test_parse_empty_object() -> None:
    report, diagnostics = parse_report({})
    assert report is not None
    assert report.organization_name == "(unknown)"
    assert report.report_id is None
    assert report.policies == ()
    found = messages(diagnostics)
    for member in ("report-id", "organization-name", "contact-info", "date-range", "policies"):
        assert f': missing required member "{member}"' in found


def test_parse_wrong_member_types() -> None:
    report, diagnostics = parse_report(
        {
            "organization-name": 12,
            "report-id": "",
            "contact-info": None,
            "date-range": "2026-11-01/2026-11-02",
            "policies": {},
        }
    )
    assert report is not None
    assert report.organization_name == "12"
    assert report.report_id is None
    found = messages(diagnostics)
    assert "report-id: is empty" in found
    assert "organization-name: expected a string, got a number (12); using its text" in found
    assert "contact-info: expected a string, got null" in found
    assert "date-range: expected an object, got string" in found
    assert "policies: expected an array, got object" in found


def test_parse_policy_edge_cases() -> None:
    report, diagnostics = parse_report(
        {
            "organization-name": "X",
            "report-id": "r1",
            "contact-info": "c",
            "date-range": {
                "start-datetime": "2026-11-02T00:00:00Z",
                "end-datetime": "2026-11-01T00:00:00Z",
            },
            "policies": [
                "nope",
                {"policy": [], "summary": {}},
                {
                    "policy": {"policy-type": "tlsa", "policy-string": 5, "mx-host": {}},
                    "failure-details": {},
                },
                {
                    "policy": {
                        "policy-type": "sts",
                        "policy-string": [],
                        "policy-domain": "a.test",
                    },
                    "summary": {
                        "total-successful-session-count": True,
                        "total-failure-session-count": 2.5,
                    },
                },
            ],
        }
    )
    assert report is not None
    found = messages(diagnostics)
    assert "date-range: end-datetime is before start-datetime" in found
    assert "policies[0]: expected an object, got string" in found
    assert "policies[1].policy: expected an object, got array; skipping this entry" in found
    assert 'policies[2].policy: missing required member "policy-domain"' in found
    assert "policies[2].policy.policy-string: expected an array of strings, got number" in found
    assert "policies[2].policy.mx-host: expected an array of strings, got object" in found
    assert 'policies[2]: missing required member "summary"; counting zero sessions' in found
    assert "policies[2].failure-details: expected an array, got object" in found
    assert (
        "policies[3].summary.total-successful-session-count: expected an integer, got boolean"
        in found
    )
    assert any("total-failure-session-count: expected a non-negative integer" in m for m in found)
    tlsa, sts = report.policies
    assert tlsa.policy_domain == "(unknown)"
    assert sts.policy_domain == "a.test"
    assert (sts.successful, sts.failed) == (0, 0)


def test_parse_missing_policy_type() -> None:
    report, diagnostics = parse_report(
        {"policies": [{"policy": {"policy-domain": "a.test"}, "summary": {}}]}
    )
    assert report is not None
    assert report.policies[0].policy_type == "unknown"
    assert 'policies[0].policy: missing required member "policy-type"' in messages(diagnostics)
    assert 'policies[0].summary: missing required member "total-successful-session-count"' in (
        messages(diagnostics)
    )


def test_parse_empty_policies() -> None:
    _, diagnostics = parse_report({"policies": []})
    assert "policies: is empty" in messages(diagnostics)


def test_parse_report_bytes_handles_bom_and_arrays() -> None:
    raw = (FIXTURES / "provider-a-2026-11-01.json").read_bytes()
    reports, diagnostics = parse_report_bytes(b"\xef\xbb\xbf" + raw, "a")
    assert diagnostics == []
    assert len(reports) == 1

    other = (FIXTURES / "provider-b-2026-11-02.json").read_bytes()
    bundle = b"[" + raw + b"," + other + b", 7]"
    reports, diagnostics = parse_report_bytes(bundle, "bundle.json")
    assert [r.source for r in reports] == ["bundle.json[0]", "bundle.json[1]"]
    assert [str(d) for d in diagnostics] == [
        "bundle.json[2]: a report must be a JSON object, got number"
    ]


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"{not json", "not valid JSON"),
        (b'{"report-id": NaN}', "not valid JSON"),
        (b'{"report-id": "\xff"}', "not valid UTF-8"),
    ],
)
def test_parse_report_bytes_errors(raw: bytes, message: str) -> None:
    reports, diagnostics = parse_report_bytes(raw, "x")
    assert reports == []
    assert len(diagnostics) == 1
    assert diagnostics[0].message.startswith(message)


def test_diagnostic_str() -> None:
    assert str(Diagnostic("f.json", "bad", "policies[0]", "id-1")) == (
        "f.json [id-1]: policies[0]: bad"
    )
    assert str(Diagnostic("f.json", "bad")) == "f.json: bad"
