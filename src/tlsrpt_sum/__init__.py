"""Offline summarizer for SMTP TLS Reporting (RFC 8460) aggregate reports."""

from tlsrpt_sum._version import __version__
from tlsrpt_sum.aggregate import Summary, summarize
from tlsrpt_sum.model import Diagnostic, FailureDetail, PolicyResult, Report
from tlsrpt_sum.parse import parse_report, parse_report_bytes
from tlsrpt_sum.sources import load_reports

__all__ = [
    "Diagnostic",
    "FailureDetail",
    "PolicyResult",
    "Report",
    "Summary",
    "__version__",
    "load_reports",
    "parse_report",
    "parse_report_bytes",
    "summarize",
]
