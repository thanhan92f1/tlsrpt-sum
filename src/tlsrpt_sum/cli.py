"""Command line interface: ``tlsrpt-sum [options] PATH...``."""

from __future__ import annotations

import argparse
import io
import sys
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import TextIO

from tlsrpt_sum._version import __version__
from tlsrpt_sum.aggregate import summarize
from tlsrpt_sum.output import CSV_TABLES, render_csv, render_json, render_problems, render_text
from tlsrpt_sum.parse import DateParseError, is_date_only, parse_datetime
from tlsrpt_sum.sources import load_reports

EXIT_OK = 0
EXIT_PROBLEMS = 1
EXIT_ERROR = 2


def _since(text: str) -> datetime:
    try:
        return parse_datetime(text)[0]
    except DateParseError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _until(text: str) -> datetime:
    """``--until`` with a bare date includes that whole day."""
    value = _since(text)
    if is_date_only(text):
        value += timedelta(days=1)
    return value


def _percent(text: str) -> float:
    try:
        value = float(text.rstrip("%"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from exc
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return value


def _positive(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlsrpt-sum",
        description=(
            "Summarize SMTP TLS Reporting (RFC 8460) aggregate reports from .json, "
            ".json.gz, .eml and mbox files or directories."
        ),
        epilog=(
            "exit status: 0 ok, 1 --problems found a policy over the threshold, "
            "2 usage error or an input path that does not exist"
        ),
    )
    parser.add_argument("paths", nargs="+", metavar="PATH", help="file, directory, or - for stdin")
    parser.add_argument(
        "-f", "--format", choices=("table", "json", "csv"), default="table", help="output format"
    )
    parser.add_argument(
        "--csv-table",
        choices=CSV_TABLES,
        default="policies",
        help="which table to write with --format csv (default: policies)",
    )
    parser.add_argument(
        "--problems",
        action="store_true",
        help="show only policies over --threshold and exit 1 if there are any",
    )
    parser.add_argument(
        "--threshold",
        type=_percent,
        default=5.0,
        metavar="PCT",
        help="failure rate in percent that counts as a problem (default: 5)",
    )
    parser.add_argument(
        "--min-sessions",
        type=_positive,
        default=1,
        metavar="N",
        help="ignore policies with fewer sessions than this in --problems (default: 1)",
    )
    parser.add_argument(
        "--since",
        type=_since,
        metavar="DATE",
        help="only reports whose start-datetime is on or after DATE (YYYY-MM-DD or RFC 3339)",
    )
    parser.add_argument(
        "--until",
        type=_until,
        metavar="DATE",
        help="only reports whose start-datetime is before the end of DATE",
    )
    parser.add_argument(
        "-d",
        "--domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="only this policy domain (repeatable)",
    )
    parser.add_argument(
        "--top", type=_positive, default=10, metavar="N", help="rows per table (default: 10)"
    )
    parser.add_argument(
        "--max-size",
        type=_positive,
        default=64,
        metavar="MIB",
        help="largest file or decompressed attachment to read (default: 64 MiB)",
    )
    parser.add_argument("-o", "--output", metavar="FILE", help="write the result to FILE")
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="do not print warnings to stderr"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    if stdout is None and isinstance(sys.stdout, io.TextIOWrapper):
        # Organisation names may not fit a legacy console code page.
        sys.stdout.reconfigure(errors="replace")
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.since and args.until and args.until <= args.since:
        parser.error("--until must be after --since")

    loaded = load_reports(args.paths, max_bytes=args.max_size * 1024 * 1024)
    summary = summarize(loaded.reports, since=args.since, until=args.until, domains=args.domain)
    summary.diagnostics[:0] = loaded.diagnostics

    if not args.quiet:
        for diagnostic in summary.diagnostics:
            print(f"warning: {diagnostic}", file=err)

    problems = summary.problems(args.threshold, args.min_sessions)
    if args.format == "json":
        text = render_json(
            summary,
            threshold=args.threshold if args.problems else None,
            problems=problems if args.problems else None,
        )
    elif args.format == "csv":
        rows = problems if args.problems and args.csv_table == "policies" else None
        text = render_csv(summary, args.csv_table, rows)
    elif args.problems:
        text = render_problems(summary, problems, args.threshold, top=args.top)
    else:
        text = render_text(summary, top=args.top)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="") as handle:
                handle.write(text)
        except OSError as exc:
            print(f"tlsrpt-sum: cannot write {args.output}: {exc.strerror or exc}", file=err)
            return EXIT_ERROR
    else:
        out.write(text)

    if loaded.missing_inputs:
        return EXIT_ERROR
    if args.problems and problems:
        return EXIT_PROBLEMS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
