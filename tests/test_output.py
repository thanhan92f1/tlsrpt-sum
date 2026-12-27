from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from tlsrpt_sum.aggregate import Summary, summarize
from tlsrpt_sum.model import Diagnostic, PolicyResult, Report
from tlsrpt_sum.output import (
    format_table,
    render_csv,
    render_json,
    render_problems,
    render_text,
)
from tlsrpt_sum.sources import load_reports

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def summary() -> Summary:
    loaded = load_reports(
        [FIXTURES / "provider-a-2026-11-01.json", FIXTURES / "provider-b-2026-11-02.json"]
    )
    return summarize(loaded.reports)


def test_format_table_alignment() -> None:
    text = format_table(["NAME", "N"], [["a", "1"], ["long-name", "100"]], {1})
    assert text.splitlines() == [
        "NAME         N",
        "---------  ---",
        "a            1",
        "long-name  100",
    ]


def test_render_text(summary: Summary) -> None:
    text = render_text(summary)
    lines = text.splitlines()
    assert lines[0] == "TLS-RPT summary: 2 reports from 2 reporters"
    assert lines[1] == "Period:   2026-11-01 00:00 to 2026-11-03 00:00 UTC"
    assert lines[2] == "Sessions: 2170 total, 2130 successful, 40 failed (1.84% failure)"
    assert "Policy domains" in lines
    assert "Top failure types" in lines
    assert "Failure details" in lines
    assert "Reporters" in lines
    row = next(line for line in lines if line.startswith("example.com"))
    assert row.split() == ["example.com", "sts", "mx1.example.com,mx2.example.com", "2000", "30",
                           "1.48%", "2"]
    assert any(line.split() == ["example.org", "no-policy-found", "-", "40", "0", "0.00%", "1"]
               for line in lines)
    assert "warning" not in text


def test_render_text_top_limits_rows(summary: Summary) -> None:
    text = render_text(summary, top=1)
    assert "Failure details (top 1 of 3)" in text
    assert "Reporters (top 1 of 2)" in text
    assert "starttls-not-supported" not in text


def test_render_text_mentions_duplicates_and_warnings() -> None:
    loaded = load_reports(
        [FIXTURES / "provider-a-2026-11-01.json", FIXTURES / "provider-a.eml",
         FIXTURES / "malformed.json"]
    )
    summary = summarize(loaded.reports)
    summary.diagnostics[:0] = loaded.diagnostics
    text = render_text(summary)
    assert text.startswith("TLS-RPT summary: 2 reports from 2 reporters (1 duplicate skipped)")
    assert text.rstrip().splitlines()[-1].endswith("warnings (see stderr, or use --format json)")


def test_render_text_empty() -> None:
    text = render_text(summarize([]))
    assert text == (
        "TLS-RPT summary: 0 reports from 0 reporters\n"
        "Sessions: 0 total, 0 successful, 0 failed (0.00% failure)\n"
    )


def test_render_problems(summary: Summary) -> None:
    problems = summary.problems(5.0)
    text = render_problems(summary, problems, 5.0)
    lines = text.splitlines()
    assert lines[0] == "PROBLEM: 1 of 3 policies exceed 5.00% failure (2 reports, 1.84% overall)"
    assert any(line.startswith("example.net") and "10.00%" in line for line in lines)
    assert not any(line.startswith("example.com") for line in lines)
    assert "tlsa-invalid" in text
    assert "certificate-expired" not in text


def test_render_problems_ok(summary: Summary) -> None:
    text = render_problems(summary, [], 20.0)
    assert text == (
        "OK: no policy exceeds 20.00% failure (2 reports, 2170 sessions, 1.84% overall)\n"
    )


def test_render_json(summary: Summary) -> None:
    data = json.loads(render_json(summary))
    assert data["reports"] == 2
    assert data["period"] == {"start": "2026-11-01T00:00:00Z", "end": "2026-11-03T00:00:00Z"}
    assert data["sessions"] == {
        "successful": 2130,
        "failed": 40,
        "total": 2170,
        "failure_rate": 1.8433,
    }
    assert data["policies"][0] == {
        "policy_domain": "example.net",
        "policy_type": "tlsa",
        "mx_hosts": ["mail.example.net"],
        "successful": 90,
        "failed": 10,
        "total": 100,
        "failure_rate": 10.0,
        "reports": 1,
    }
    assert data["result_types"][0] == {"result_type": "certificate-expired", "sessions": 20}
    assert data["failures"][0]["receiving_ip"] == "203.0.113.25"
    assert data["reporters"][0]["organization_name"] == "Mail Provider A"
    assert data["warnings"] == []
    assert "problems" not in data


def test_render_json_with_problems_and_warnings(summary: Summary) -> None:
    summary.diagnostics.append(Diagnostic("x.json", "bad", "policies[0]", "id-9"))
    data = json.loads(render_json(summary, threshold=5.0, problems=summary.problems(5.0)))
    assert data["threshold"] == 5.0
    assert [p["policy_domain"] for p in data["problems"]] == ["example.net"]
    assert data["warnings"] == [
        {"source": "x.json", "report_id": "id-9", "path": "policies[0]", "message": "bad"}
    ]


def test_render_csv_tables(summary: Summary) -> None:
    rows = list(csv.reader(io.StringIO(render_csv(summary))))
    assert rows[0][:3] == ["policy_domain", "policy_type", "mx_hosts"]
    assert rows[2] == ["example.com", "sts", "mx1.example.com mx2.example.com", "2000", "30",
                       "2030", "1.4778", "2"]

    failures = list(csv.reader(io.StringIO(render_csv(summary, "failures"))))
    assert failures[0] == ["policy_domain", "result_type", "receiving_mx_hostname",
                           "receiving_ip", "sessions", "reports"]
    assert failures[1] == ["example.com", "certificate-expired", "mx2.example.com",
                           "203.0.113.25", "20", "1"]

    reporters = list(csv.reader(io.StringIO(render_csv(summary, "reporters"))))
    assert reporters[1][:3] == ["Mail Provider A", "smtp-tls-reporting@provider-a.example", "1"]

    only = list(csv.reader(io.StringIO(render_csv(summary, rows=summary.problems(5.0)))))
    assert [r[0] for r in only[1:]] == ["example.net"]

    with pytest.raises(ValueError, match="unknown CSV table"):
        render_csv(summary, "nope")


def test_render_csv_defuses_formulas() -> None:
    report = Report(
        organization_name="=HYPERLINK(\"http://example.com\")",
        report_id="r",
        contact_info="@contact",
        start=None,
        end=None,
        policies=(PolicyResult("sts", "example.com", 1, 0),),
    )
    rows = list(csv.reader(io.StringIO(render_csv(summarize([report]), "reporters"))))
    assert rows[1][0].startswith("'=")
    assert rows[1][1] == "'@contact"
