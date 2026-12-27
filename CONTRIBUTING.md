# Contributing

Thanks for your interest in tlsrpt-sum.

## Ground rules

* The package has no runtime dependencies and should stay that way; use the
  standard library.
* Base parsing changes on the text of RFC 8460 and quote the section in the
  pull request. Real-world deviations from the RFC are welcome too, but should
  produce a warning rather than be accepted silently.
* Never commit real reports. They contain your own and other people's IP
  addresses and host names. Write synthetic fixtures with documentation names
  and addresses: `example.com`, `example.net`, `example.org`, `.test`, and the
  IP ranges from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  and RFC 3849 (`2001:db8::/32`).
* Every new warning or output field needs a test.

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest --cov
ruff check .
mypy
sh scripts/build-pyz.sh dist/tlsrpt-sum.pyz   # optional: single-file build
```

CI runs the tests on Python 3.10 to 3.13 on Linux and Windows, plus ruff,
mypy in strict mode, a wheel/sdist/zipapp build and a gitleaks scan.

## Pull requests

Keep pull requests focused, describe the motivation, and add an entry to
`CHANGELOG.md` under "Unreleased".
