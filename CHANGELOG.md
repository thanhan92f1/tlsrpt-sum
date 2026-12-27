# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Parser for RFC 8460 aggregate reports that checks every member of the
  report schema and turns deviations (missing members, wrong types, negative
  counts, bad RFC 3339 dates, unknown policy and result types, failure details
  that exceed the failure total) into warnings with a JSON path and report id.
- Input detection by content: JSON, gzip (`application/tlsrpt+gzip`), e-mail
  messages, mbox (including CRLF and gzipped mboxes), stdin and recursive
  directories, with size caps against gzip bombs.
- Deduplication by organisation and `report-id`, with a warning when two
  copies differ.
- Aggregation per policy domain, policy type and MX set; failure types;
  failure details per receiving MX and IP; reporters.
- Table, JSON and CSV output (`policies`, `failures`, `reporters`), CSV
  formula escaping.
- `--problems` with `--threshold` and `--min-sessions` and exit status 1 for
  monitoring; `--since`, `--until` and `--domain` filters.
- Release artefacts: wheel, sdist, a `tlsrpt-sum.pyz` zipapp and `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/tlsrpt-sum/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/tlsrpt-sum/releases/tag/v0.1.0
