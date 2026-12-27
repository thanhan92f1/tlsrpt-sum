from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tlsrpt_sum import __version__
from tlsrpt_sum.cli import EXIT_ERROR, EXIT_OK, EXIT_PROBLEMS, main

FIXTURES = Path(__file__).parent / "fixtures"
A = str(FIXTURES / "provider-a-2026-11-01.json")
B = str(FIXTURES / "provider-b-2026-11-02.json")


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_table_output() -> None:
    code, out, err = run(A, B)
    assert code == EXIT_OK
    assert out.startswith("TLS-RPT summary: 2 reports from 2 reporters\n")
    assert err == ""


def test_directory_with_duplicates_and_warnings() -> None:
    code, out, err = run(str(FIXTURES))
    assert code == EXIT_OK
    assert out.startswith("TLS-RPT summary: 3 reports from 3 reporters (4 duplicates skipped)")
    assert "warning: " in err
    assert "malformed.json [sloppy-1]: date-range.end-datetime" in err


def test_quiet_suppresses_warnings() -> None:
    code, _, err = run("-q", str(FIXTURES / "malformed.json"))
    assert code == EXIT_OK
    assert err == ""


def test_json_output() -> None:
    code, out, _ = run("--format", "json", A, B)
    assert code == EXIT_OK
    data = json.loads(out)
    assert data["sessions"]["total"] == 2170
    assert "problems" not in data


def test_csv_output() -> None:
    code, out, _ = run("-f", "csv", "--csv-table", "failures", A)
    assert code == EXIT_OK
    assert out.splitlines()[0].startswith("policy_domain,result_type,")
    assert len(out.splitlines()) == 3


def test_problems_exit_code() -> None:
    code, out, _ = run("--problems", A, B)
    assert code == EXIT_PROBLEMS
    assert out.startswith("PROBLEM: 1 of 3 policies exceed 5.00% failure")

    code, out, _ = run("--problems", "--threshold", "10%", A, B)
    assert code == EXIT_OK
    assert out.startswith("OK: no policy exceeds 10.00% failure")

    code, _, _ = run("--problems", "--min-sessions", "500", A, B)
    assert code == EXIT_OK


def test_problems_with_json_and_csv() -> None:
    code, out, _ = run("--problems", "--format", "json", "--threshold", "1", A, B)
    assert code == EXIT_PROBLEMS
    data = json.loads(out)
    assert data["threshold"] == 1.0
    assert [p["policy_domain"] for p in data["problems"]] == ["example.net", "example.com"]

    code, out, _ = run("--problems", "-f", "csv", A, B)
    assert code == EXIT_PROBLEMS
    assert [line.split(",")[0] for line in out.splitlines()] == ["policy_domain", "example.net"]


def test_since_until_and_domain() -> None:
    code, out, _ = run("-f", "json", "--since", "2026-11-02", A, B)
    assert json.loads(out)["reports"] == 1

    code, out, _ = run("-f", "json", "--until", "2026-11-01", A, B)
    data = json.loads(out)
    assert data["reports"] == 1  # a bare --until date includes that whole day
    assert data["reporters"][0]["organization_name"] == "Mail Provider A"

    code, out, _ = run("-f", "json", "--until", "2026-11-01T00:00:00Z", A, B)
    assert json.loads(out)["reports"] == 0

    code, out, _ = run("-f", "json", "-d", "example.org", "-d", "example.net", A, B)
    domains = [p["policy_domain"] for p in json.loads(out)["policies"]]
    assert domains == ["example.net", "example.org"]
    assert code == EXIT_OK


def test_output_file(tmp_path: Path) -> None:
    target = tmp_path / "summary.json"
    code, out, _ = run("-f", "json", "-o", str(target), A)
    assert code == EXIT_OK
    assert out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["reports"] == 1


def test_output_file_error(tmp_path: Path) -> None:
    code, _, err = run("-o", str(tmp_path / "missing-dir" / "x.txt"), A)
    assert code == EXIT_ERROR
    assert "cannot write" in err


def test_missing_input_exit_code(tmp_path: Path) -> None:
    code, out, err = run(A, str(tmp_path / "nope"))
    assert code == EXIT_ERROR
    assert "no such file or directory" in err
    assert out.startswith("TLS-RPT summary: 1 report from 1 reporter\n")


def test_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    data = Path(B).read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    code, out, _ = run("-f", "json", "-")
    assert code == EXIT_OK
    assert json.loads(out)["reporters"][0]["organization_name"] == "Relay B"


@pytest.mark.parametrize(
    "argv",
    [
        ["--threshold", "150", A],
        ["--threshold", "lots", A],
        ["--top", "0", A],
        ["--top", "x", A],
        ["--since", "last week", A],
        ["--since", "2026-11-02", "--until", "2026-11-01", A],
        [],
    ],
)
def test_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == EXIT_ERROR
    assert "usage:" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == f"tlsrpt-sum {__version__}"


def test_default_streams(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-q", A]) == EXIT_OK
    assert capsys.readouterr().out.startswith("TLS-RPT summary: 1 report")


def test_python_dash_m() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "tlsrpt_sum", "--problems", A, B],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == EXIT_PROBLEMS
    assert result.stdout.startswith("PROBLEM:")
