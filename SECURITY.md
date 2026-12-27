# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/tlsrpt-sum/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

TLS reports arrive by e-mail from anyone who can send mail to your `rua=`
address, so tlsrpt-sum treats every input as untrusted. Crashes, hangs,
unbounded memory use (for example decompression bombs that get past the
`--max-size` cap), output that a spreadsheet or terminal would execute, or a
crafted report that hides failures from the summary are security issues.
