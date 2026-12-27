"""Find TLS-RPT reports in files, directories, e-mail messages and mboxes.

Inputs are recognised by their content, not their name: gzip data is
decompressed (with a size cap against decompression bombs), JSON is parsed as
a report, ``From `` at the start of a file means an mbox, and anything else is
tried as a single RFC 5322 message. Inside messages, attachments with the
media types of RFC 8460, section 5.3 (``application/tlsrpt+gzip`` and
``application/tlsrpt+json``) or a ``.json``/``.gz`` file name are read.
"""

from __future__ import annotations

import gzip
import io
import sys
import zlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from typing import BinaryIO

from tlsrpt_sum.model import Diagnostic, Report
from tlsrpt_sum.parse import parse_report_bytes

DEFAULT_MAX_BYTES = 64 * 1024 * 1024

# File name suffixes picked up when walking a directory. Files named on the
# command line are always read, whatever their name.
DIRECTORY_SUFFIXES = (".json", ".gz", ".eml", ".mbox", ".mbx", ".msg")

REPORT_MEDIA_TYPES = frozenset(
    {
        "application/tlsrpt+gzip",
        "application/tlsrpt+json",
        "application/gzip",
        "application/x-gzip",
        "application/json",
    }
)

_MAX_NESTING = 3


@dataclass
class LoadResult:
    """Everything read from the inputs, in input order."""

    reports: list[Report] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    missing_inputs: list[str] = field(default_factory=list)
    files_read: int = 0


class _TooLargeError(Exception):
    pass


def _gunzip(raw: bytes, limit: int) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise _TooLargeError
    return data


def _looks_like_json(raw: bytes) -> bool:
    head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
    return head[:1] in (b"{", b"[")


def split_mbox(raw: bytes) -> list[bytes]:
    """Split mbox data into messages.

    A message starts at a line beginning with ``From `` that is at the start
    of the data or follows an empty line. The ``From `` separator line itself
    is dropped. This copes with mboxo, mboxrd, CRLF line ends and data that
    did not come from a file (stdin, a gzip member) where :mod:`mailbox`
    cannot be used.
    """
    messages: list[bytes] = []
    current: list[bytes] | None = None
    previous_blank = True
    for line in raw.splitlines(keepends=True):
        if line.startswith(b"From ") and previous_blank:
            if current is not None:
                messages.append(b"".join(current))
            current = []
            previous_blank = False
            continue
        if current is not None:
            current.append(line)
        previous_blank = line in (b"\n", b"\r\n")
    if current is not None:
        messages.append(b"".join(current))
    return messages


class _Reader:
    def __init__(self, result: LoadResult, max_bytes: int) -> None:
        self.result = result
        self.max_bytes = max_bytes

    def warn(self, source: str, message: str) -> None:
        self.result.diagnostics.append(Diagnostic(source, message))

    def add_json(self, raw: bytes, source: str) -> None:
        reports, diagnostics = parse_report_bytes(raw, source)
        self.result.reports.extend(reports)
        self.result.diagnostics.extend(diagnostics)

    def maybe_gunzip(self, raw: bytes, source: str) -> bytes | None:
        if raw[:2] != b"\x1f\x8b":
            return raw
        try:
            return _gunzip(raw, self.max_bytes)
        except _TooLargeError:
            self.warn(source, f"decompressed data exceeds {self.max_bytes} bytes; skipped")
        except (OSError, EOFError, zlib.error) as exc:
            self.warn(source, f"corrupt gzip data: {exc}")
        return None

    def add_bytes(self, raw: bytes, source: str, depth: int = 0) -> None:
        data = self.maybe_gunzip(raw, source)
        if data is None:
            return
        if data is not raw and depth < _MAX_NESTING:
            self.add_bytes(data, source, depth + 1)
            return
        if _looks_like_json(data):
            self.add_json(data, source)
        elif data.startswith(b"From "):
            self.add_mbox(data, source)
        elif not data.strip():
            self.warn(source, "empty input")
        else:
            self.add_message_bytes(data, source)

    def add_mbox(self, raw: bytes, source: str) -> None:
        messages = split_mbox(raw)
        for number, message in enumerate(messages, start=1):
            self.add_message_bytes(message, f"{source}#{number}")

    def add_message_bytes(self, raw: bytes, source: str) -> None:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        if not message.keys():
            self.warn(source, "not JSON, gzip, an e-mail message or an mbox; skipped")
            return
        self.add_message(message, source)

    def add_message(self, message: EmailMessage, source: str) -> None:
        found = 0
        for index, part in enumerate(message.walk()):
            if part.is_multipart():
                continue
            media_type = part.get_content_type().lower()
            filename = part.get_filename() or ""
            lower_name = filename.lower()
            by_name = lower_name.endswith((".json", ".gz", ".json.gz"))
            if media_type not in REPORT_MEDIA_TYPES and not by_name:
                continue
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                continue
            found += 1
            label = f"{source}:{filename or f'part{index}'}"
            data = self.maybe_gunzip(payload, label)
            if data is None:
                continue
            if not _looks_like_json(data):
                self.warn(label, f"attachment ({media_type}) does not contain JSON; skipped")
                continue
            self.add_json(data, label)
        if not found:
            subject = message.get("Subject")
            hint = f" (subject: {subject!s})" if subject else ""
            self.warn(source, f"no TLS-RPT attachment found in message{hint}")

    def add_file(self, path: Path) -> None:
        source = str(path)
        try:
            size = path.stat().st_size
            if size > self.max_bytes:
                self.warn(source, f"file is larger than {self.max_bytes} bytes; skipped")
                return
            raw = path.read_bytes()
        except OSError as exc:
            self.warn(source, f"cannot read: {exc.strerror or exc}")
            return
        self.result.files_read += 1
        self.add_bytes(raw, source)


def _walk(directory: Path) -> Iterator[Path]:
    for path in sorted(directory.rglob("*")):
        if path.is_file() and path.name.lower().endswith(DIRECTORY_SUFFIXES):
            yield path


def load_reports(
    inputs: Sequence[str | Path],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    stdin: BinaryIO | None = None,
) -> LoadResult:
    """Read every report from ``inputs`` (files, directories or ``-``)."""
    result = LoadResult()
    reader = _Reader(result, max_bytes)
    for item in inputs:
        if str(item) == "-":
            stream = stdin if stdin is not None else sys.stdin.buffer
            raw = stream.read(max_bytes + 1)
            if len(raw) > max_bytes:
                reader.warn("<stdin>", f"input is larger than {max_bytes} bytes; skipped")
                continue
            result.files_read += 1
            reader.add_bytes(raw, "<stdin>")
            continue
        path = Path(item)
        if path.is_dir():
            for child in _walk(path):
                reader.add_file(child)
        elif path.exists():
            reader.add_file(path)
        else:
            result.missing_inputs.append(str(item))
            reader.warn(str(item), "no such file or directory")
    return result

