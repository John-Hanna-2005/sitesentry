# SiteSentry

[![CI](https://github.com/John-Hanna-2005/sitesentry/actions/workflows/ci.yml/badge.svg)](https://github.com/John-Hanna-2005/sitesentry/actions/workflows/ci.yml)

A command line tool that checks a website's security configuration and says how to fix what it finds. It's built for people who run small sites and want a clear list, not a grade.

SiteSentry is passive. It makes two ordinary page requests, three TLS handshakes and two DNS lookups, plus up to ten more to follow SPF `include` and `redirect` and one for each DKIM selector you name. It doesn't crawl, guess paths or send attack payloads. Only run it on sites you own or have permission to test.

## What it checks

| Area | Checks |
| --- | --- |
| TLS | Certificate validity and expiry, [TLS 1.0 and 1.1](#old-tls-versions), HTTP to HTTPS redirect |
| Headers | HSTS, Content-Security-Policy, framing, MIME sniffing, Referrer-Policy, server version |
| Cookies | Secure, HttpOnly on session cookies, SameSite, [name prefixes and `SameSite=None`](#cookies) |
| Page | [Mixed content](#mixed-content): scripts, styles, frames and images loaded over HTTP |
| Email DNS | SPF, including its [10-lookup limit](#spf), DMARC, and [DKIM](#dkim) for selectors you name |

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
- `--email-domain example.com` sets the domain for SPF, DMARC and DKIM when it differs from the host.
- `--config accepted.toml` reads [accepted risks](#accepted-risks) from that file instead of `sitesentry.toml`.
- `--dkim-selector google` checks the [DKIM](#dkim) key for that selector. Repeat it to check more.

Exit codes: `0` passed, `1` findings at or above the threshold, `2` some checks couldn't finish, the report couldn't be written or the arguments or config file were invalid.

## Accepted risks

Some findings are decisions rather than mistakes. List them in `sitesentry.toml`, in the directory you run SiteSentry from, and they stop failing the audit:

```toml
[[accept]]
rule = "HDR-REFERRER"
reason = "A partner needs the full URL until their new API is live"
expires = 2027-06-30

[[accept]]
rule = "DNS-DMARC-NONE"
reason = "Still collecting DMARC reports"
```

| Key | Meaning |
| --- | --- |
| `rule` | The rule ID shown next to the finding. Required. |
| `reason` | Why you accept it, on one line. Required, and copied into reports. |
| `expires` | Last day the entry applies, in UTC, written as a date without quotes. Optional. |

Accepted findings are still listed in every report, apart from the others, with the reason. They don't count toward `--fail-on`. A check that couldn't finish still makes the audit incomplete.

After the `expires` date the finding counts again, and SiteSentry prints a warning naming the rule.

SiteSentry stops with exit code `2`, before making any request, if the file can't be read or has anything it doesn't understand: an unknown key or rule ID, a missing reason, or a rule listed twice. The same goes for a file over 64 KiB. A missing `sitesentry.toml` is fine; a missing `--config` file is an error.

## GitHub Action

This workflow audits a site every Monday and sends the findings to code scanning:

```yaml
name: SiteSentry

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions: {}

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write # to upload the report
      # A private repository also needs:
      # actions: read
      # contents: read
    steps:
      - uses: John-Hanna-2005/sitesentry@main
        id: sitesentry
        with:
          target: example.com
          fail-on: medium
      - uses: github/codeql-action/upload-sarif@v4
        # Upload even when findings fail the job, but never an incomplete audit.
        if: ${{ !cancelled() && steps.sitesentry.outputs.complete == 'true' }}
        with:
          sarif_file: ${{ steps.sitesentry.outputs.sarif-file }}
          category: sitesentry
```

Replace `example.com` with a site you own or have permission to test. `@main` follows the latest code; put a commit SHA there to stay on a version you've looked at.

To use [accepted risks](#accepted-risks), put `sitesentry.toml` at the top of your repository and check it out before the audit. This needs `contents: read` in the job's permissions:

```yaml
      - uses: actions/checkout@v6
```

| Input | Meaning |
| --- | --- |
| `target` | Domain or URL to audit. Required. |
| `fail-on` | Lowest severity that fails the step: `info`, `low`, `medium` or `high` (the default). |

| Output | Meaning |
| --- | --- |
| `sarif-file` | Path of the [SARIF](#sarif-output) report. |
| `complete` | `true` if every check finished, `false` if some didn't. |

The step fails on findings at or above `fail-on`, and also when a check couldn't finish. The text report is printed in the job log. If the audit doesn't run at all, both outputs are empty.

Keep the `complete` condition on the upload: code scanning can close alerts for checks that didn't run. If you audit more than one site, give each upload its own `category`.

## Cookies

Some cookies are dropped by the browser because their attributes contradict each other. SiteSentry reports these as medium severity:

| Cookie | Needs |
| --- | --- |
| Name starts with `__Host-` | `Secure`, `Path=/` and no `Domain` |
| Name starts with `__Secure-` | `Secure` |
| Sets `SameSite=None` | `Secure` |

Prefixes are matched without regard to case, as [the cookie specification draft](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/) has browsers do. A cookie with no name whose value starts with either prefix is reported too, whatever its attributes, because browsers reject it. A cookie without `Secure` is also reported as missing it, because not every client enforces these rules.

## Mixed content

SiteSentry reads up to 2 MiB of the home page it gets over HTTPS and looks for `http://` addresses the browser would load. Nothing it finds is requested.

| Kind | Looks at | Severity |
| --- | --- | --- |
| Active | `<script src>`, `<link rel="stylesheet">`, `<iframe>`, `<frame>` | medium |
| Passive | `<img src>` and `srcset`, `<source srcset>` in `<picture>`, image buttons, video posters | low |

Relative addresses are resolved against `<base href>`. If the response's Content-Security-Policy has `upgrade-insecure-requests`, both kinds are reported as info. Each finding lists up to five addresses, without credentials, query strings or fragments.

The audit is reported as incomplete if the page is over 2 MiB, can't be read in full or in time, is sent compressed, has a `<base href>` over 2048 characters, or comes with a status other than 2xx. What was read is still checked, except for a compressed page. If the page isn't HTML, or HTTPS redirects to HTTP, the report says mixed content wasn't checked.

## Old TLS versions

SiteSentry makes one handshake offering only TLS 1.0 and one offering only TLS 1.1, and reports each one the server completes (medium severity). [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) says neither version may be used.

A version counts as refused only if the server answers with a `protocol_version` alert or picks a version that wasn't offered. Anything else, including a local OpenSSL that can't offer the version, is reported as not tested, and the audit is incomplete.

## SPF

SiteSentry follows `include` and `redirect` and counts the terms that make a receiver query DNS: `include`, `redirect`, `a`, `mx`, `ptr` and `exists`, in every record reached. [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) allows 10. It reports records over the limit, loops, targets without exactly one SPF record, and `+all` reached through an `include` or `redirect`.

If a target can't be looked up, or uses macros, the audit is reported as incomplete.

## DKIM

```bash
sitesentry example.com --dkim-selector google --dkim-selector s1
```

A DKIM key lives at `<selector>._domainkey.<domain>`, and DNS has no way to list the selectors in use. Find yours in your mail provider's settings, or after `s=` in the `DKIM-Signature` header of a message you sent.

For each selector, SiteSentry reports:

| Finding | Severity |
| --- | --- |
| No key record | medium |
| Revoked key (empty `p=`) | medium |
| Malformed record or unreadable key | medium |
| RSA key under 1024 bits, which receivers [treat as invalid](https://www.rfc-editor.org/rfc/rfc8301#section-3.2) | medium |
| RSA key of 1024 bits or more, but under 2048 | low |

Ed25519 keys are accepted. A key type other than RSA or Ed25519, or a failed lookup, is reported as an incomplete audit. Without `--dkim-selector`, the report says DKIM wasn't checked, and the exit code isn't affected.

## HTML report

```bash
sitesentry example.com --format html --output report.html
```

The report is one file with inline styles and no scripts, images or links, so opening it makes no requests. It's laid out to be read on a phone or printed. Everything taken from the audited site is escaped. If some checks couldn't finish, they're listed above the findings.

## SARIF output

```bash
sitesentry example.com --format sarif > sitesentry.sarif
```

The report is SARIF 2.1.0, which GitHub code scanning can import. It has one rule per rule ID found. [Accepted risks](#accepted-risks) are included as results with a `suppressions` entry holding the reason.

| Severity | `level` | `security-severity` |
| --- | --- | --- |
| high | `error` | 8.0 |
| medium | `warning` | 5.0 |
| low | `note` | 2.0 |
| info | `note` | not set |

If one rule has findings of different severities, its score is the highest of them. Checks that couldn't finish are listed as tool notifications, `executionSuccessful` is `false`, and the exit code follows the rules above. Notes on what wasn't checked are also listed as notifications, and change neither.

## Design notes

- **Network code is separate from the checks.** `fetch.py` does all the I/O, and each check is a function from data to findings, so the tests run offline.
- **CSP is parsed, not string matched.** `'unsafe-inline'` isn't reported when a nonce or hash makes browsers ignore it, and multiple policies are combined the way browsers combine them.
- **Failed checks are reported.** A DNS timeout shows up as an incomplete audit, never as a pass.
- **Cookie values never appear in reports.**
- **Accepting a risk doesn't hide it.** The finding moves to its own section, and a config file that can't be understood stops the run.

## Limitations

- Only the home page is checked, so headers set on other routes, and mixed content on other pages, are missed.
- Mixed content is found in the HTML as sent. Anything added by scripts, loaded by CSS (`url()`, `@import`, fonts) or by another framed page is missed, as are `<noscript>` contents, audio, video, `<object>`, `<embed>`, preloads and forms that submit over HTTP. `upgrade-insecure-requests` in a `<meta>` tag isn't taken into account.
- The HTML report shows one run. It can quote response header values, redirect URLs, cookie names and resource addresses, so look it over before sharing it.
- An accepted risk covers every finding with that rule ID, on every site audited with the file. You can't accept a rule for one cookie, resource or site only.
- GitHub code scanning may not act on SARIF `suppressions`, so an accepted risk can still show as an open alert there.
- Session cookies are recognized by name.
- Only cookies set by the final response are checked, not ones set during redirects. Cookies that browsers reject for being `Secure` or prefixed but sent over plain HTTP aren't reported as rejected.
- Some servers turn an old TLS version down by closing the connection or with a general `handshake_failure` alert. Those can't be told apart from other failures, so they show as not tested.
- The old version handshakes can only use ciphers the local OpenSSL has, and only reach the server that answers this connection, not every server behind the name. SSL 3.0 and earlier aren't checked.
- A website has no source files, so SARIF results use the hostname as a placeholder path. Code scanning can't show a code preview for them.
- Code scanning may not show that a SARIF report came from an incomplete audit, and can close alerts for checks that didn't run. Check the exit code before uploading. The [GitHub Action](#github-action) has a `complete` output for this, because exit code `1` can also come from an incomplete audit.
- A site that stays incomplete gets no upload, so its code scanning alerts aren't updated until every check finishes. The failed job is the only signal.
- The GitHub Action is tested on `ubuntu-latest` and doesn't support Windows runners. It has no inputs for `--email-domain` or `--dkim-selector`, and installs its dependencies from PyPI on each run without pinned versions.
- The SPF count is the most a receiver could need. A sender that matches an early term stops sooner, so an over-limit record can still pass some mail.
- SPF counting stops at the eleventh lookup, so problems further into an over-limit record aren't reported.
- SPF isn't fully validated. Syntax errors, the limit on lookups that return nothing and the number of addresses behind `mx` and `ptr` aren't checked.
- DKIM is only checked for the selectors you name. The record's `h=`, `s=` and `t=` tags aren't checked, and neither is whether your mail is actually signed.

Planned work is in the [issues](https://github.com/John-Hanna-2005/sitesentry/issues).

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

## License

MIT
