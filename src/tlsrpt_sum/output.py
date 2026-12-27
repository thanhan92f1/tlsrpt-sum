"""Render a :class:`Summary` as a text table, JSON or CSV."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from tlsrpt_sum.aggregate import FailureRow, PolicyRow, Summary

CSV_TABLES = ("policies", "failures", "reporters")


def _iso(value: datetime | None) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def _pct(value: float) -> str:
    return f"{value:.2f}%"


def _mx(hosts: Sequence[str]) -> str:
    return ",".join(hosts) if hosts else "-"


def format_table(headers: Sequence[str], rows: Sequence[Sequence[str]], numeric: set[int]) -> str:
    """Lay out ``rows`` in aligned columns; columns in ``numeric`` are right-aligned."""
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def line(cells: Sequence[str]) -> str:
        parts = [
            cell.rjust(widths[i]) if i in numeric else cell.ljust(widths[i])
            for i, cell in enumerate(cells)
        ]
        return "  ".join(parts).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out.extend(line(row) for row in rows)
    return "\n".join(out)


def _policy_table(rows: Sequence[PolicyRow]) -> str:
    return format_table(
        ["DOMAIN", "POLICY", "MX", "SUCCESSFUL", "FAILED", "FAILURE", "REPORTS"],
        [
            [
                r.policy_domain,
                r.policy_type,
                _mx(r.mx_hosts),
                str(r.successful),
                str(r.failed),
                _pct(r.failure_rate),
                str(r.reports),
            ]
            for r in rows
        ],
        {3, 4, 5, 6},
    )


def _failure_table(rows: Sequence[FailureRow]) -> str:
    return format_table(
        ["DOMAIN", "RESULT TYPE", "RECEIVING MX", "RECEIVING IP", "SESSIONS", "REPORTS"],
        [
            [
                r.policy_domain,
                r.result_type,
                r.receiving_mx_hostname or "-",
                r.receiving_ip or "-",
                str(r.sessions),
                str(r.reports),
            ]
            for r in rows
        ],
        {4, 5},
    )


def _header(summary: Summary) -> list[str]:
    reporters = len(summary.reporters)
    first = (
        f"{summary.reports} report{'s' if summary.reports != 1 else ''} from "
        f"{reporters} reporter{'s' if reporters != 1 else ''}"
    )
    extras = []
    if summary.duplicates:
        extras.append(f"{summary.duplicates} duplicate{'s' if summary.duplicates != 1 else ''}")
    if summary.filtered_out:
        extras.append(f"{summary.filtered_out} filtered out")
    if extras:
        first += f" ({', '.join(extras)} skipped)"
    lines = [f"TLS-RPT summary: {first}"]
    if summary.start or summary.end:
        start = summary.start.strftime("%Y-%m-%d %H:%M") if summary.start else "?"
        end = summary.end.strftime("%Y-%m-%d %H:%M") if summary.end else "?"
        lines.append(f"Period:   {start} to {end} UTC")
    lines.append(
        f"Sessions: {summary.total} total, {summary.successful} successful, "
        f"{summary.failed} failed ({_pct(summary.failure_rate)} failure)"
    )
    return lines


def render_text(summary: Summary, *, top: int = 10) -> str:
    """The full human-readable report."""
    out = _header(summary)
    if summary.policies:
        out += ["", "Policy domains", _policy_table(summary.policies)]
    if summary.result_types:
        rows = [[name, str(count)] for name, count in summary.result_types[:top]]
        out += ["", "Top failure types", format_table(["RESULT TYPE", "SESSIONS"], rows, {1})]
    if summary.failures:
        shown = summary.failures[:top]
        title = "Failure details"
        if len(summary.failures) > len(shown):
            title += f" (top {len(shown)} of {len(summary.failures)})"
        out += ["", title, _failure_table(shown)]
    if summary.reporters:
        rows = [
            [
                r.organization_name,
                str(r.reports),
                str(r.successful),
                str(r.failed),
                _pct(r.failure_rate),
            ]
            for r in summary.reporters[:top]
        ]
        title = "Reporters"
        if len(summary.reporters) > top:
            title += f" (top {top} of {len(summary.reporters)})"
        out += [
            "",
            title,
            format_table(
                ["ORGANIZATION", "REPORTS", "SUCCESSFUL", "FAILED", "FAILURE"], rows, {1, 2, 3, 4}
            ),
        ]
    if summary.diagnostics:
        count = len(summary.diagnostics)
        plural = "s" if count != 1 else ""
        out += ["", f"{count} warning{plural} (see stderr, or use --format json)"]
    return "\n".join(out) + "\n"


def render_problems(
    summary: Summary, problems: Sequence[PolicyRow], threshold: float, *, top: int = 10
) -> str:
    """Only the policy rows over the threshold and their failure details."""
    if not problems:
        return (
            f"OK: no policy exceeds {_pct(threshold)} failure "
            f"({summary.reports} reports, {summary.total} sessions, "
            f"{_pct(summary.failure_rate)} overall)\n"
        )
    rows = len(summary.policies)
    out = [
        f"PROBLEM: {len(problems)} of {rows} polic{'ies' if rows != 1 else 'y'} "
        f"exceed {_pct(threshold)} failure "
        f"({summary.reports} reports, {_pct(summary.failure_rate)} overall)",
        "",
        _policy_table(problems),
    ]
    domains = {p.policy_domain for p in problems}
    failures = [f for f in summary.failures if f.policy_domain in domains][:top]
    if failures:
        out += ["", "Failure details", _failure_table(failures)]
    return "\n".join(out) + "\n"


def summary_to_dict(
    summary: Summary,
    *,
    threshold: float | None = None,
    problems: Sequence[PolicyRow] | None = None,
) -> dict[str, Any]:
    """A JSON-ready dictionary; the format is documented in the README."""

    def policy(r: PolicyRow) -> dict[str, Any]:
        return {
            "policy_domain": r.policy_domain,
            "policy_type": r.policy_type,
            "mx_hosts": list(r.mx_hosts),
            "successful": r.successful,
            "failed": r.failed,
            "total": r.total,
            "failure_rate": round(r.failure_rate, 4),
            "reports": r.reports,
        }

    data: dict[str, Any] = {
        "reports": summary.reports,
        "duplicates": summary.duplicates,
        "filtered_out": summary.filtered_out,
        "period": {"start": _iso(summary.start), "end": _iso(summary.end)},
        "sessions": {
            "successful": summary.successful,
            "failed": summary.failed,
            "total": summary.total,
            "failure_rate": round(summary.failure_rate, 4),
        },
        "policies": [policy(r) for r in summary.policies],
        "result_types": [{"result_type": n, "sessions": c} for n, c in summary.result_types],
        "failures": [
            {
                "policy_domain": f.policy_domain,
                "result_type": f.result_type,
                "receiving_mx_hostname": f.receiving_mx_hostname,
                "receiving_ip": f.receiving_ip,
                "sessions": f.sessions,
                "reports": f.reports,
            }
            for f in summary.failures
        ],
        "reporters": [
            {
                "organization_name": r.organization_name,
                "contact_info": r.contact_info,
                "reports": r.reports,
                "successful": r.successful,
                "failed": r.failed,
                "failure_rate": round(r.failure_rate, 4),
            }
            for r in summary.reporters
        ],
        "warnings": [
            {"source": d.source, "report_id": d.report_id, "path": d.path, "message": d.message}
            for d in summary.diagnostics
        ],
    }
    if threshold is not None and problems is not None:
        data["threshold"] = threshold
        data["problems"] = [policy(r) for r in problems]
    return data


def render_json(
    summary: Summary,
    *,
    threshold: float | None = None,
    problems: Sequence[PolicyRow] | None = None,
) -> str:
    data = summary_to_dict(summary, threshold=threshold, problems=problems)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe(row: list[object]) -> list[object]:
    """Defuse cells a spreadsheet would run as a formula (CSV injection).

    Organisation names and contact details come from untrusted reports.
    """
    return [
        "'" + cell if isinstance(cell, str) and cell.startswith(_FORMULA_PREFIXES) else cell
        for cell in row
    ]


def render_csv(
    summary: Summary, table: str = "policies", rows: Sequence[PolicyRow] | None = None
) -> str:
    """One CSV table: ``policies`` (or the given policy rows), ``failures`` or ``reporters``."""
    header: list[str]
    data: list[list[object]]
    if table == "policies":
        header = [
            "policy_domain",
            "policy_type",
            "mx_hosts",
            "successful",
            "failed",
            "total",
            "failure_rate",
            "reports",
        ]
        data = [
            [
                r.policy_domain,
                r.policy_type,
                " ".join(r.mx_hosts),
                r.successful,
                r.failed,
                r.total,
                f"{r.failure_rate:.4f}",
                r.reports,
            ]
            for r in (summary.policies if rows is None else rows)
        ]
    elif table == "failures":
        header = [
            "policy_domain",
            "result_type",
            "receiving_mx_hostname",
            "receiving_ip",
            "sessions",
            "reports",
        ]
        data = [
            [
                f.policy_domain,
                f.result_type,
                f.receiving_mx_hostname or "",
                f.receiving_ip or "",
                f.sessions,
                f.reports,
            ]
            for f in summary.failures
        ]
    elif table == "reporters":
        header = [
            "organization_name",
            "contact_info",
            "reports",
            "successful",
            "failed",
            "failure_rate",
        ]
        data = [
            [
                p.organization_name,
                p.contact_info or "",
                p.reports,
                p.successful,
                p.failed,
                f"{p.failure_rate:.4f}",
            ]
            for p in summary.reporters
        ]
    else:
        raise ValueError(f"unknown CSV table {table!r}; choose from {', '.join(CSV_TABLES)}")
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(_safe(row) for row in data)
    return buffer.getvalue()
