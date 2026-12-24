# SiteSentry

[![CI](https://github.com/John-Hanna-2005/sitesentry/actions/workflows/ci.yml/badge.svg)](https://github.com/John-Hanna-2005/sitesentry/actions/workflows/ci.yml)

A command line tool that checks a website's security configuration and says how to fix what it finds. It's built for people who run small sites and want a clear list, not a grade.

SiteSentry is passive. It makes two ordinary page requests, one TLS handshake and two DNS lookups. It doesn't crawl, guess paths or send attack payloads. Only run it on sites you own or have permission to test.

## What it checks

| Area | Checks |
| --- | --- |
| TLS | Certificate validity and expiry, HTTP to HTTPS redirect |
| Headers | HSTS, Content-Security-Policy, framing, MIME sniffing, Referrer-Policy, server version |
| Cookies | Secure, HttpOnly on session cookies, SameSite |
| Email DNS | SPF and DMARC |

## Install and run

Needs Python 3.11 or newer.

```bash
git clone https://github.com/John-Hanna-2005/sitesentry.git
cd sitesentry
pip install .
sitesentry example.com
```

Options:

- `--format json` prints a report for scripts.
- `--format sarif` prints a [SARIF](#sarif-output) report.
- `--format html` prints an [HTML report](#html-report).
- `--output report.txt` writes the report to a file instead of the terminal, replacing the file if it exists.
- `--fail-on medium` sets the lowest severity that makes the command fail. The default is `high`.
- `--email-domain example.com` sets the domain for SPF and DMARC when it differs from the host.

Exit codes: `0` passed, `1` findings at or above the threshold, `2` some checks couldn't finish or the report couldn't be written.

## HTML report

```bash
sitesentry example.com --format html --output report.html
```

The report is one file with inline styles and no scripts, images or links, so opening it makes no requests. It's laid out to be read on a phone or printed. Everything taken from the audited site is escaped. If some checks couldn't finish, they're listed above the findings.

## SARIF output

```bash
sitesentry example.com --format sarif > sitesentry.sarif
```

The report is SARIF 2.1.0, which GitHub code scanning can import. It has one rule per rule ID found:

| Severity | `level` | `security-severity` |
| --- | --- | --- |
| high | `error` | 8.0 |
| medium | `warning` | 5.0 |
| low | `note` | 2.0 |
| info | `note` | not set |

If one rule has findings of different severities, its score is the highest of them. Checks that couldn't finish are listed as tool notifications, `executionSuccessful` is `false`, and the exit code follows the rules above.

## Design notes

- **Network code is separate from the checks.** `fetch.py` does all the I/O, and each check is a function from data to findings, so the tests run offline.
- **CSP is parsed, not string matched.** `'unsafe-inline'` isn't reported when a nonce or hash makes browsers ignore it, and multiple policies are combined the way browsers combine them.
- **Failed checks are reported.** A DNS timeout shows up as an incomplete audit, never as a pass.
- **Cookie values never appear in reports.**

## Limitations

- Only the home page is checked, so headers set on other routes are missed.
- The HTML report shows one run. It can quote response header values, redirect URLs and cookie names, so look it over before sharing it.
- Session cookies are recognized by name.
- A website has no source files, so SARIF results use the hostname as a placeholder path. Code scanning can't show a code preview for them.
- Code scanning may not show that a SARIF report came from an incomplete audit, and can close alerts for checks that didn't run. Check the exit code before uploading.
- SPF `include` and `redirect` targets aren't followed, and DKIM isn't checked.

Planned work is in the [issues](https://github.com/John-Hanna-2005/sitesentry/issues).

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

## License

MIT
