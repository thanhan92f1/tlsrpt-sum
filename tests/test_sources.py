from __future__ import annotations

import gzip
import io
import shutil
from email.message import EmailMessage
from pathlib import Path

from tlsrpt_sum.sources import LoadResult, load_reports, split_mbox

FIXTURES = Path(__file__).parent / "fixtures"
REPORT_A = FIXTURES / "provider-a-2026-11-01.json"
REPORT_B = FIXTURES / "provider-b-2026-11-02.json"


def warnings(result: LoadResult) -> list[str]:
    return [str(d) for d in result.diagnostics]


def make_message(
    attachments: list[tuple[bytes, str, str | None]], subject: str = "Report Domain: example.com"
) -> bytes:
    message = EmailMessage()
    message["From"] = "noreply@reporter.example"
    message["To"] = "tlsrpt@example.com"
    message["Subject"] = subject
    message.set_content("TLS report attached.\n")
    for data, media_type, filename in attachments:
        maintype, subtype = media_type.split("/")
        message.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return message.as_bytes()


def test_load_plain_json() -> None:
    result = load_reports([REPORT_A])
    assert result.diagnostics == []
    assert result.files_read == 1
    (report,) = result.reports
    assert report.organization_name == "Mail Provider A"
    assert report.source == str(REPORT_A)


def test_load_gzip_fixture() -> None:
    result = load_reports([FIXTURES / "provider-a-2026-11-01.json.gz"])
    assert result.diagnostics == []
    assert [r.report_id for r in result.reports] == ["2026-11-01T00:00:00Z_example.com"]


def test_load_eml_fixture() -> None:
    result = load_reports([FIXTURES / "provider-a.eml"])
    assert result.diagnostics == []
    (report,) = result.reports
    assert report.failed == 30
    assert report.source.endswith(
        "provider-a.eml:provider-a.example!example.com!1793491200!1793577599!001.json.gz"
    )


def test_load_mbox_fixture() -> None:
    result = load_reports([FIXTURES / "inbox.mbox"])
    assert result.diagnostics == []
    assert [r.organization_name for r in result.reports] == ["Mail Provider A", "Relay B"]
    assert "inbox.mbox#1:" in result.reports[0].source
    assert "inbox.mbox#2:" in result.reports[1].source


def test_load_directory_recursively(tmp_path: Path) -> None:
    nested = tmp_path / "2026" / "11"
    nested.mkdir(parents=True)
    shutil.copy(REPORT_A, nested / "a.json")
    shutil.copy(FIXTURES / "inbox.mbox", tmp_path / "inbox.MBOX")
    (tmp_path / "notes.txt").write_text("ignored: not a report suffix\n", encoding="utf-8")
    result = load_reports([tmp_path])
    assert result.diagnostics == []
    assert result.files_read == 2
    assert len(result.reports) == 3


def test_missing_input_is_recorded(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    result = load_reports([missing])
    assert result.missing_inputs == [str(missing)]
    assert warnings(result) == [f"{missing}: no such file or directory"]


def test_stdin_input() -> None:
    raw = gzip.compress(REPORT_B.read_bytes())
    result = load_reports(["-"], stdin=io.BytesIO(raw))
    assert result.diagnostics == []
    assert result.reports[0].source == "<stdin>"
    assert result.files_read == 1


def test_stdin_too_large() -> None:
    result = load_reports(["-"], stdin=io.BytesIO(b"{" + b" " * 100 + b"}"), max_bytes=10)
    assert result.reports == []
    assert warnings(result) == ["<stdin>: input is larger than 10 bytes; skipped"]


def test_file_too_large(tmp_path: Path) -> None:
    path = tmp_path / "big.json"
    path.write_bytes(b"{" + b" " * 100 + b"}")
    result = load_reports([path], max_bytes=10)
    assert warnings(result) == [f"{path}: file is larger than 10 bytes; skipped"]


def test_gzip_bomb_is_capped(tmp_path: Path) -> None:
    path = tmp_path / "bomb.json.gz"
    path.write_bytes(gzip.compress(b"{" + b" " * 100_000 + b"}"))
    assert path.stat().st_size < 1000
    result = load_reports([path], max_bytes=1000)
    assert result.reports == []
    assert warnings(result) == [f"{path}: decompressed data exceeds 1000 bytes; skipped"]


def test_corrupt_gzip(tmp_path: Path) -> None:
    path = tmp_path / "broken.json.gz"
    path.write_bytes(gzip.compress(REPORT_A.read_bytes())[:40])
    result = load_reports([path])
    assert result.reports == []
    assert len(result.diagnostics) == 1
    assert "corrupt gzip data" in result.diagnostics[0].message


def test_unrecognised_and_empty_files(tmp_path: Path) -> None:
    text = tmp_path / "random.json"
    text.write_bytes(b"hello world, this is not a report\n")
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"\n")
    result = load_reports([text, empty])
    assert warnings(result) == [
        f"{text}: not JSON, gzip, an e-mail message or an mbox; skipped",
        f"{empty}: empty input",
    ]


def test_message_attachment_variants(tmp_path: Path) -> None:
    raw_a = REPORT_A.read_bytes()
    raw_b = REPORT_B.read_bytes()
    path = tmp_path / "multi.eml"
    path.write_bytes(
        make_message(
            [
                (gzip.compress(raw_a), "application/octet-stream", "a.json.gz"),
                (raw_b, "application/json", None),
                (b"PK\x03\x04 not a report", "application/tlsrpt+gzip", "z.zip"),
                (b"<html></html>", "text/html", "page.html"),
            ]
        )
    )
    result = load_reports([path])
    assert [r.organization_name for r in result.reports] == ["Mail Provider A", "Relay B"]
    assert result.reports[0].source == f"{path}:a.json.gz"
    assert result.reports[1].source.startswith(f"{path}:part")
    assert warnings(result) == [
        f"{path}:z.zip: attachment (application/tlsrpt+gzip) does not contain JSON; skipped"
    ]


def test_message_with_corrupt_gzip_attachment(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.eml"
    path.write_bytes(make_message([(b"\x1f\x8b\x08\x00junk", "application/tlsrpt+gzip", "r.gz")]))
    result = load_reports([path])
    assert result.reports == []
    assert "corrupt gzip data" in warnings(result)[0]


def test_message_without_report(tmp_path: Path) -> None:
    path = tmp_path / "hello.eml"
    path.write_bytes(make_message([], subject="Lunch?"))
    result = load_reports([path])
    assert warnings(result) == [f"{path}: no TLS-RPT attachment found in message (subject: Lunch?)"]


def test_crlf_mbox_on_stdin() -> None:
    first = make_message([(REPORT_A.read_bytes(), "application/tlsrpt+json", "a.json")])
    packed = gzip.compress(REPORT_B.read_bytes())
    second = make_message([(packed, "application/tlsrpt+gzip", "b.gz")])
    mbox = (
        b"From reporter@example.net Mon Nov  2 00:00:00 2026\n"
        + first
        + b"\n\nFrom reporter@example.net Tue Nov  3 00:00:00 2026\n"
        + second
    ).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    result = load_reports(["-"], stdin=io.BytesIO(mbox))
    assert result.diagnostics == []
    assert [r.organization_name for r in result.reports] == ["Mail Provider A", "Relay B"]
    assert result.reports[0].source == "<stdin>#1:a.json"


def test_gzipped_mbox(tmp_path: Path) -> None:
    path = tmp_path / "archive.mbox.gz"
    path.write_bytes(gzip.compress((FIXTURES / "inbox.mbox").read_bytes()))
    result = load_reports([path])
    assert result.diagnostics == []
    assert len(result.reports) == 2


def test_split_mbox() -> None:
    data = (
        b"From a@example.com Mon Nov  2 00:00:00 2026\n"
        b"Subject: one\n\nbody one\n\n"
        b"From b@example.com Mon Nov  2 00:00:01 2026\n"
        b"Subject: two\n\nbody two\n"
    )
    assert split_mbox(data) == [
        b"Subject: one\n\nbody one\n\n",
        b"Subject: two\n\nbody two\n",
    ]
    # A "From " line that does not follow an empty line belongs to the body.
    data = (
        b"From a@example.com Mon Nov  2 00:00:00 2026\n"
        b"Subject: one\n\nline\nFrom inside a paragraph\n"
    )
    assert len(split_mbox(data)) == 1
    assert split_mbox(b"no separator at all\n") == []
