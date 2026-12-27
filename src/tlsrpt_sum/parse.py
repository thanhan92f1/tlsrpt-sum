"""Parse RFC 8460 JSON reports, collecting problems as diagnostics.

The parser follows the report schema of RFC 8460, section 4.4, but never
raises on bad data. Every deviation becomes a :class:`Diagnostic`; a report is
only rejected when it is not a JSON object at all. A policy entry is skipped
when it lacks a usable ``policy`` member, and a failure detail is skipped when
it lacks a result type or session count, since neither can be counted.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from tlsrpt_sum.model import (
    POLICY_TYPES,
    RESULT_TYPES,
    Diagnostic,
    FailureDetail,
    PolicyResult,
    Report,
)

UNKNOWN_ORGANIZATION = "(unknown)"

_RFC3339 = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})"
    r"(?:[Tt ](?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?P<frac>\.\d+)?"
    r"(?P<tz>[Zz]|[+-]\d{2}:?\d{2})?)?$"
)


class DateParseError(ValueError):
    """Raised by :func:`parse_datetime` for text that is not RFC 3339."""


def parse_datetime(text: str) -> tuple[datetime, bool]:
    """Parse an RFC 3339 timestamp into an aware UTC datetime.

    Returns ``(value, exact)`` where ``exact`` is false when the text had no
    time or no UTC offset and UTC midnight / UTC was assumed. Fractions of a
    second of any length are accepted (``datetime.fromisoformat`` on Python
    3.10 only takes 3 or 6 digits, and does not know ``Z``).
    """
    match = _RFC3339.match(text.strip())
    if match is None:
        raise DateParseError(f"not an RFC 3339 date-time: {text!r}")
    try:
        year, month, day = (int(x) for x in match["date"].split("-"))
        if match["h"] is None:
            return datetime(year, month, day, tzinfo=timezone.utc), False
        micro = 0
        if match["frac"]:
            micro = int((match["frac"][1:] + "000000")[:6])
        tz_text = match["tz"]
        exact = tz_text is not None
        tz = timezone.utc
        if tz_text and tz_text not in ("Z", "z"):
            sign = -1 if tz_text[0] == "-" else 1
            digits = tz_text[1:].replace(":", "")
            hours, minutes = int(digits[:2]), int(digits[2:])
            if hours > 23 or minutes > 59:
                raise DateParseError(f"bad UTC offset in {text!r}")
            tz = timezone(sign * timedelta(hours=hours, minutes=minutes))
        second = int(match["s"])
        leap = second == 60
        value = datetime(
            year,
            month,
            day,
            int(match["h"]),
            int(match["m"]),
            59 if leap else second,
            micro,
            tzinfo=tz,
        )
    except ValueError as exc:
        raise DateParseError(f"invalid date-time {text!r}: {exc}") from exc
    if leap:
        value += timedelta(seconds=1)
    return value.astimezone(timezone.utc), exact


def is_date_only(text: str) -> bool:
    """Whether ``text`` is a bare ``YYYY-MM-DD`` date without a time."""
    match = _RFC3339.match(text.strip())
    return match is not None and match["h"] is None


class _Context:
    def __init__(self, source: str) -> None:
        self.source = source
        self.report_id: str | None = None
        self.diagnostics: list[Diagnostic] = []

    def warn(self, path: str, message: str) -> None:
        self.diagnostics.append(Diagnostic(self.source, message, path, self.report_id))


def _type_name(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _string(
    ctx: _Context, obj: dict[str, Any], key: str, path: str, *, required: bool
) -> str | None:
    if key not in obj:
        if required:
            ctx.warn(path, f'missing required member "{key}"')
        return None
    value = obj[key]
    member = f"{path}.{key}" if path else key
    if isinstance(value, str):
        if not value.strip() and required:
            ctx.warn(member, "is empty")
            return None
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ctx.warn(member, f"expected a string, got a number ({value!r}); using its text")
        return str(value)
    ctx.warn(member, f"expected a string, got {_type_name(value)}")
    return None


def _count(ctx: _Context, obj: dict[str, Any], key: str, path: str) -> int | None:
    member = f"{path}.{key}" if path else key
    if key not in obj:
        ctx.warn(path, f'missing required member "{key}"')
        return None
    value = obj[key]
    if isinstance(value, bool):
        ctx.warn(member, f"expected an integer, got {_type_name(value)}")
        return None
    if isinstance(value, int):
        if value < 0:
            ctx.warn(member, f"negative count {value}")
            return None
        return value
    if isinstance(value, float) and value.is_integer() and value >= 0:
        ctx.warn(member, f"expected an integer, got {value!r}; using {int(value)}")
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        ctx.warn(member, f"expected an integer, got the string {value!r}")
        return int(value.strip())
    ctx.warn(member, f"expected a non-negative integer, got {_type_name(value)} {value!r}")
    return None


def _string_list(
    ctx: _Context, obj: dict[str, Any], key: str, path: str
) -> tuple[str, ...] | None:
    """Read a member that should be an array of strings.

    A bare string is accepted as a one-element array: the examples in RFC 8460
    show ``mx-host`` as a string and many reporters follow them.
    """
    if key not in obj:
        return None
    value = obj[key]
    member = f"{path}.{key}"
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, list):
        ctx.warn(member, f"expected an array of strings, got {_type_name(value)}")
        return None
    items: list[str] = []
    for index, item in enumerate(value):
        if isinstance(item, str):
            items.append(item)
        else:
            ctx.warn(f"{member}[{index}]", f"expected a string, got {_type_name(item)}")
    return tuple(items)


def _normalise_domain(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _ip(ctx: _Context, obj: dict[str, Any], key: str, path: str) -> str | None:
    value = _string(ctx, obj, key, path, required=False)
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        ctx.warn(f"{path}.{key}", f"not an IP address: {value!r}")
        return value


def _datetime(ctx: _Context, obj: dict[str, Any], key: str, path: str) -> datetime | None:
    text = _string(ctx, obj, key, path, required=True)
    if text is None:
        return None
    try:
        value, exact = parse_datetime(text)
    except DateParseError as exc:
        ctx.warn(f"{path}.{key}", str(exc))
        return None
    if not exact:
        ctx.warn(f"{path}.{key}", f"{text!r} has no time zone offset; assuming UTC")
    return value


def _failure_detail(ctx: _Context, raw: object, path: str) -> FailureDetail | None:
    if not isinstance(raw, dict):
        ctx.warn(path, f"expected an object, got {_type_name(raw)}")
        return None
    result_type = _string(ctx, raw, "result-type", path, required=True)
    count = _count(ctx, raw, "failed-session-count", path)
    if result_type is None or count is None:
        ctx.warn(path, "skipping failure detail without result type or session count")
        return None
    result_type = result_type.strip().lower()
    if result_type not in RESULT_TYPES:
        ctx.warn(f"{path}.result-type", f"unknown result type {result_type!r}")
    mx = _string(ctx, raw, "receiving-mx-hostname", path, required=False)
    helo = _string(ctx, raw, "receiving-mx-helo", path, required=False)
    return FailureDetail(
        result_type=result_type,
        failed_session_count=count,
        sending_mta_ip=_ip(ctx, raw, "sending-mta-ip", path),
        receiving_mx_hostname=_normalise_domain(mx) if mx else None,
        receiving_mx_helo=helo,
        receiving_ip=_ip(ctx, raw, "receiving-ip", path),
        additional_information=_string(ctx, raw, "additional-information", path, required=False),
        failure_reason_code=_string(ctx, raw, "failure-reason-code", path, required=False),
    )


def _policy(ctx: _Context, raw: object, path: str) -> PolicyResult | None:
    if not isinstance(raw, dict):
        ctx.warn(path, f"expected an object, got {_type_name(raw)}")
        return None
    policy = raw.get("policy")
    ppath = f"{path}.policy"
    if not isinstance(policy, dict):
        if policy is None:
            ctx.warn(path, 'missing required member "policy"; skipping this entry')
        else:
            ctx.warn(ppath, f"expected an object, got {_type_name(policy)}; skipping this entry")
        return None

    policy_type = _string(ctx, policy, "policy-type", ppath, required=True)
    if policy_type is None:
        policy_type = "unknown"
    else:
        policy_type = policy_type.strip().lower()
        if policy_type not in POLICY_TYPES:
            ctx.warn(f"{ppath}.policy-type", f"unknown policy type {policy_type!r}")

    domain = _string(ctx, policy, "policy-domain", ppath, required=True)
    domain = _normalise_domain(domain) if domain else "(unknown)"

    policy_string = _string_list(ctx, policy, "policy-string", ppath)
    if policy_string is None:
        policy_string = ()
        if policy_type in ("sts", "tlsa"):
            ctx.warn(ppath, f'missing "policy-string" for a {policy_type} policy')
    mx_hosts = _string_list(ctx, policy, "mx-host", ppath) or ()
    mx_hosts = tuple(_normalise_domain(m) for m in mx_hosts if m.strip())

    successful = failed = 0
    summary = raw.get("summary")
    spath = f"{path}.summary"
    if isinstance(summary, dict):
        successful = _count(ctx, summary, "total-successful-session-count", spath) or 0
        failed = _count(ctx, summary, "total-failure-session-count", spath) or 0
    elif summary is None:
        ctx.warn(path, 'missing required member "summary"; counting zero sessions')
    else:
        ctx.warn(spath, f"expected an object, got {_type_name(summary)}; counting zero sessions")

    details: list[FailureDetail] = []
    raw_details = raw.get("failure-details")
    dpath = f"{path}.failure-details"
    if isinstance(raw_details, list):
        for index, item in enumerate(raw_details):
            detail = _failure_detail(ctx, item, f"{dpath}[{index}]")
            if detail is not None:
                details.append(detail)
    elif raw_details is not None:
        ctx.warn(dpath, f"expected an array, got {_type_name(raw_details)}")

    detailed = sum(d.failed_session_count for d in details)
    if detailed > failed:
        ctx.warn(
            path,
            f"failure-details add up to {detailed} sessions but "
            f"total-failure-session-count is {failed}",
        )

    return PolicyResult(
        policy_type=policy_type,
        policy_domain=domain,
        successful=successful,
        failed=failed,
        policy_string=policy_string,
        mx_hosts=mx_hosts,
        failure_details=tuple(details),
    )


def parse_report(
    data: object, source: str = "<input>"
) -> tuple[Report | None, list[Diagnostic]]:
    """Build a :class:`Report` from decoded JSON.

    Returns ``(None, diagnostics)`` only when ``data`` is not a JSON object.
    """
    ctx = _Context(source)
    if not isinstance(data, dict):
        ctx.warn("", f"a report must be a JSON object, got {_type_name(data)}")
        return None, ctx.diagnostics

    report_id = _string(ctx, data, "report-id", "", required=True)
    ctx.report_id = report_id
    organization = _string(ctx, data, "organization-name", "", required=True)
    contact = _string(ctx, data, "contact-info", "", required=True)

    start = end = None
    date_range = data.get("date-range")
    if isinstance(date_range, dict):
        start = _datetime(ctx, date_range, "start-datetime", "date-range")
        end = _datetime(ctx, date_range, "end-datetime", "date-range")
        if start and end and end < start:
            ctx.warn("date-range", "end-datetime is before start-datetime")
    elif date_range is None:
        ctx.warn("", 'missing required member "date-range"')
    else:
        ctx.warn("date-range", f"expected an object, got {_type_name(date_range)}")

    policies: list[PolicyResult] = []
    raw_policies = data.get("policies")
    if isinstance(raw_policies, list):
        if not raw_policies:
            ctx.warn("policies", "is empty")
        for index, item in enumerate(raw_policies):
            policy = _policy(ctx, item, f"policies[{index}]")
            if policy is not None:
                policies.append(policy)
    elif raw_policies is None:
        ctx.warn("", 'missing required member "policies"')
    else:
        ctx.warn("policies", f"expected an array, got {_type_name(raw_policies)}")

    report = Report(
        organization_name=organization.strip() if organization else UNKNOWN_ORGANIZATION,
        report_id=report_id,
        contact_info=contact,
        start=start,
        end=end,
        policies=tuple(policies),
        source=source,
    )
    return report, ctx.diagnostics


def _reject_constant(name: str) -> None:
    raise ValueError(f"invalid JSON number {name}")


def parse_report_bytes(
    raw: bytes, source: str = "<input>"
) -> tuple[list[Report], list[Diagnostic]]:
    """Decode JSON bytes and parse the report(s) they contain.

    A top-level JSON array is accepted as a list of reports, which is handy
    for files that bundle several reports, although RFC 8460 itself only
    defines single-object documents.
    """
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return [], [Diagnostic(source, f"not valid UTF-8: {exc}")]
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        return [], [Diagnostic(source, f"not valid JSON: {exc}")]

    items = data if isinstance(data, list) else [data]
    reports: list[Report] = []
    diagnostics: list[Diagnostic] = []
    for index, item in enumerate(items):
        label = f"{source}[{index}]" if isinstance(data, list) else source
        report, diags = parse_report(item, label)
        diagnostics.extend(diags)
        if report is not None:
            reports.append(report)
    return reports, diagnostics
