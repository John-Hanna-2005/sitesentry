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
- `--fail-on medium` sets the lowest severity that makes the command fail. The default is `high`.
- `--email-domain example.com` sets the domain for SPF and DMARC when it differs from the host.

Exit codes: `0` passed, `1` findings at or above the threshold, `2` some checks couldn't finish.

## Design notes

- **Network code is separate from the checks.** `fetch.py` does all the I/O, and each check is a function from data to findings, so the tests run offline.
- **CSP is parsed, not string matched.** `'unsafe-inline'` isn't reported when a nonce or hash makes browsers ignore it, and multiple policies are combined the way browsers combine them.
- **Failed checks are reported.** A DNS timeout shows up as an incomplete audit, never as a pass.
- **Cookie values never appear in reports.**

## Limitations

- Only the home page is checked, so headers set on other routes are missed.
- Session cookies are recognized by name.
- SPF `include` and `redirect` targets aren't followed, and DKIM isn't checked.

Planned work is in the [issues](https://github.com/John-Hanna-2005/sitesentry/issues).

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

## License

MIT
