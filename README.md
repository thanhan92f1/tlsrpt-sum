# tlsrpt-sum

[![CI](https://github.com/thanhan92f1/tlsrpt-sum/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/tlsrpt-sum/actions/workflows/ci.yml)

Offline summarizer for **SMTP TLS Reporting** ([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460))
aggregate reports.

If you publish a `_smtp._tls` TXT record (`v=TLSRPTv1; rua=mailto:...`) next to
MTA-STS or DANE, sending providers mail you a JSON report every day saying how
many TLS sessions to your MX hosts succeeded and why the others failed. One
report is easy to read; a mailbox full of them from many providers is not.
`tlsrpt-sum` reads them all, drops repeated reports, and tells you per policy
domain and MX how much mail failed and why. A `--problems` mode exits non-zero
when a failure rate crosses a threshold, so it can run from cron or a
monitoring check.

It is a single pure-Python package with **no runtime dependencies** and never
touches the network.

## Features

* Inputs: `.json`, `.json.gz` (`application/tlsrpt+gzip`), e-mail messages
  (`.eml`) and mbox files with report attachments, stdin (`-`), and directories
  (searched recursively). Files are recognised by content, so a gzipped mbox
  or a report without an extension also works.
* Strict parsing against the RFC 8460 report schema: every missing member,
  wrong type, negative count, invalid date, unknown policy or result type and
  inconsistent failure total is reported as a warning (with the JSON path and
  report id), and the rest of the report is still used.
* Duplicate reports (same organisation and `report-id`, for example the same
  mail exported twice) are counted once.
* Outputs: a human-readable table, JSON, and CSV (`policies`, `failures` or
  `reporters` table).
* `--problems` mode with `--threshold` and `--min-sessions`, exit status 1 when
  any policy is over the threshold.
* `--since` / `--until` and `--domain` filters.
* Safety limits: files and decompressed attachments are capped (64 MiB by
  default) to defuse gzip bombs, and CSV cells that a spreadsheet would run as
  formulas are escaped.

## Install

Requires Python 3.10 or newer. The package is not on PyPI; install a release
wheel from the [releases page](https://github.com/thanhan92f1/tlsrpt-sum/releases)
or straight from Git:

```sh
pipx install https://github.com/thanhan92f1/tlsrpt-sum/releases/download/v0.1.0/tlsrpt_sum-0.1.0-py3-none-any.whl
# or
python -m pip install "git+https://github.com/thanhan92f1/tlsrpt-sum@v0.1.0"
```

Each release also has `tlsrpt-sum.pyz`, a single-file
[zipapp](https://docs.python.org/3/library/zipapp.html) that runs with any
Python 3.10+ and needs no installation:

```sh
python3 tlsrpt-sum.pyz ~/Mail/tlsrpt/
```

Verify downloads with `sha256sum -c SHA256SUMS --ignore-missing`.

## Usage

```sh
tlsrpt-sum reports/                       # every .json, .gz, .eml, .mbox below reports/
tlsrpt-sum ~/mail/tlsrpt.mbox --since 2026-11-01 --until 2026-11-30
tlsrpt-sum -f json reports/ > summary.json
tlsrpt-sum -f csv --csv-table failures reports/ > failures.csv
tlsrpt-sum --domain example.com reports/
zcat report.json.gz | tlsrpt-sum -
```

Example table output:

```text
$ tlsrpt-sum reports/
TLS-RPT summary: 2 reports from 2 reporters
Period:   2026-11-01 00:00 to 2026-11-03 00:00 UTC
Sessions: 2170 total, 2130 successful, 40 failed (1.84% failure)

Policy domains
DOMAIN       POLICY           MX                               SUCCESSFUL  FAILED  FAILURE  REPORTS
-----------  ---------------  -------------------------------  ----------  ------  -------  -------
example.net  tlsa             mail.example.net                         90      10   10.00%        1
example.com  sts              mx1.example.com,mx2.example.com        2000      30    1.48%        2
example.org  no-policy-found  -                                        40       0    0.00%        1

Top failure types
RESULT TYPE             SESSIONS
----------------------  --------
certificate-expired           20
starttls-not-supported        10
tlsa-invalid                  10

Failure details
DOMAIN       RESULT TYPE             RECEIVING MX      RECEIVING IP  SESSIONS  REPORTS
-----------  ----------------------  ----------------  ------------  --------  -------
example.com  certificate-expired     mx2.example.com   203.0.113.25        20        1
example.com  starttls-not-supported  mx1.example.com   203.0.113.24        10        1
example.net  tlsa-invalid            mail.example.net  2001:db8::53        10        1

Reporters
ORGANIZATION     REPORTS  SUCCESSFUL  FAILED  FAILURE
---------------  -------  ----------  ------  -------
Mail Provider A        1        1200      30    2.44%
Relay B                1         930      10    1.06%
```

The `MX` column is the `mx-host` list of the applied policy (for MTA-STS
these are the patterns from the policy file); the receiving MX of each failure
is in the failure details. RFC 8460 only gives success counts per policy, not
per MX host, so success rates are per policy domain and MX set.

### Monitoring with `--problems`

```sh
tlsrpt-sum --problems --threshold 2 --min-sessions 100 -q /var/mail/tlsrpt/
```

prints either

```text
OK: no policy exceeds 2.00% failure (14 reports, 182220 sessions, 0.31% overall)
```

or the offending policies and their failure details, and exits with status 1.
For example, in a crontab:

```cron
15 7 * * * tlsrpt-sum --problems --since "$(date -d yesterday +\%F)" -q /srv/tlsrpt/ > /dev/null || echo "TLS-RPT failure rate too high"
```

### Options

| Option | Meaning |
|---|---|
| `-f, --format table\|json\|csv` | output format (default `table`) |
| `--csv-table policies\|failures\|reporters` | which table `--format csv` writes |
| `--problems` | only policies over the threshold; exit 1 if there are any |
| `--threshold PCT` | failure rate that counts as a problem, `0`-`100` (default 5) |
| `--min-sessions N` | ignore policies with fewer sessions in `--problems` (default 1) |
| `--since DATE` | reports whose `start-datetime` is on or after DATE |
| `--until DATE` | reports whose `start-datetime` is before DATE; a bare `YYYY-MM-DD` includes that day |
| `-d, --domain DOMAIN` | only this policy domain (repeatable) |
| `--top N` | rows in the failure and reporter tables (default 10) |
| `--max-size MIB` | largest file or decompressed attachment read (default 64) |
| `-o, --output FILE` | write the result to a file |
| `-q, --quiet` | do not print warnings on stderr |

Dates are `YYYY-MM-DD` or RFC 3339 date-times and are compared in UTC.

Exit status: `0` success, `1` `--problems` found a policy over the threshold,
`2` usage error or an input path that does not exist.

### Warnings

Problems in the input never stop the run. They are printed on stderr:

```text
warning: reports/sloppy.json [sloppy-1]: date-range.end-datetime: not an RFC 3339 date-time: 'yesterday'
warning: reports/sloppy.json [sloppy-1]: policies[0].summary.total-failure-session-count: negative count -3
warning: reports/sloppy.json [sloppy-1]: policies[0]: failure-details add up to 5 sessions but total-failure-session-count is 0
warning: mail/inbox.mbox#7: no TLS-RPT attachment found in message (subject: Out of office)
```

and included in the `warnings` array of the JSON output. A policy entry
without a `policy` object, and a failure detail without a `result-type` or
`failed-session-count`, cannot be counted and are skipped; everything else is
kept with the best available value.

### JSON output

```json
{
  "reports": 2,
  "duplicates": 0,
  "filtered_out": 0,
  "period": {"start": "2026-11-01T00:00:00Z", "end": "2026-11-03T00:00:00Z"},
  "sessions": {"successful": 2130, "failed": 40, "total": 2170, "failure_rate": 1.8433},
  "policies": [{"policy_domain": "example.net", "policy_type": "tlsa", "mx_hosts": ["mail.example.net"],
                "successful": 90, "failed": 10, "total": 100, "failure_rate": 10.0, "reports": 1}],
  "result_types": [{"result_type": "certificate-expired", "sessions": 20}],
  "failures": [{"policy_domain": "example.com", "result_type": "certificate-expired",
                "receiving_mx_hostname": "mx2.example.com", "receiving_ip": "203.0.113.25",
                "sessions": 20, "reports": 1}],
  "reporters": [{"organization_name": "Mail Provider A", "contact_info": "smtp-tls-reporting@provider-a.example",
                 "reports": 1, "successful": 1200, "failed": 30, "failure_rate": 2.439}],
  "warnings": []
}
```

(lists shortened). With `--problems`, `threshold` and `problems` are added.
Failure rates are percentages.

### As a library

```python
from tlsrpt_sum import load_reports, summarize

loaded = load_reports(["reports/"])
summary = summarize(loaded.reports)
for row in summary.problems(threshold=2.0):
    print(row.policy_domain, row.policy_type, f"{row.failure_rate:.2f}%")
```

## Limitations

* Offline only: it does not fetch mail (point it at an mbox, `.eml` files or a
  directory your mail client exports to) and does not check your DNS or
  MTA-STS policy.
* Zip attachments are not read; RFC 8460 specifies gzip only.
* Reports from the same organisation with the same `report-id` are treated as
  duplicates and the first one wins; reports without a `report-id` cannot be
  deduplicated.
* The `--since`/`--until` filter looks at each report's `start-datetime` only.
* DKIM signatures on report mail (RFC 8460, section 3) are not verified.

## Related

[dmarcsum](https://github.com/thanhan92f1/dmarcsum) is a sibling tool for DMARC
aggregate (RUA) reports, which use a different, XML-based format.

## License

MIT, see [LICENSE](LICENSE).
