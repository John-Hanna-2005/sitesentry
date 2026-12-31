"""Runs every check against one site."""

import ssl
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import partial
from urllib.parse import urlsplit

from sitesentry import fetch
from sitesentry.checks import cookies, dkim, email_dns, headers, mixed_content, tls
from sitesentry.models import AcceptedRisk, Audit

OLD_TLS_VERSIONS = {"1.0": ssl.TLSVersion.TLSv1, "1.1": ssl.TLSVersion.TLSv1_1}


def normalize_target(target: str) -> str:
    """Turn a domain or URL into a bare hostname."""
    parts = urlsplit(target if "://" in target else f"https://{target}")
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"not a website address: {target}")
    if parts.port not in {None, 80, 443}:
        raise ValueError("custom ports are not supported yet")
    return parts.hostname


def normalize_selectors(selectors: Sequence[str]) -> list[str]:
    """Check DKIM selectors are DNS names, and drop repeats."""
    for selector in selectors:
        if not dkim.SELECTOR.fullmatch(selector):
            raise ValueError(f"not a DKIM selector: {selector!r}")
    # DNS names don't depend on case.
    return list(dict.fromkeys(selector.lower() for selector in selectors))


def run(
    target: str,
    email_domain: str | None = None,
    dkim_selectors: Sequence[str] = (),
    accepted_risks: Sequence[AcceptedRisk] = (),
) -> Audit:
    host = normalize_target(target)
    selectors = normalize_selectors(dkim_selectors)
    domain = email_domain or host.removeprefix("www.")
    audit = Audit(target=host)

    def https_checks():
        response = fetch.fetch(f"https://{host}/", read_body=True)
        return [
            *headers.check(response),
            *cookies.check(response),
            *mixed_content.check(response, audit.errors, audit.notes),
        ]

    steps = {
        "TLS": lambda: tls.check(fetch.inspect_tls(host)),
        "HTTPS": https_checks,
        "HTTP redirect": lambda: tls.check_redirect(fetch.fetch(f"http://{host}/")),
        "Email DNS": lambda: email_dns.check(domain, fetch.lookup_txt, audit.errors),
    }
    for name, version in OLD_TLS_VERSIONS.items():
        steps[f"TLS {name}"] = partial(_old_version_check, host, name, version)
    for selector in selectors:
        steps[f"DKIM {selector}"] = partial(
            dkim.check, selector, domain, fetch.lookup_txt, audit.errors
        )
    if not selectors:
        audit.notes.append(
            "DKIM wasn't checked. Use --dkim-selector to name a selector you sign with."
        )
    # One failed step shouldn't hide the others, but it must show in the report.
    for name, step in steps.items():
        try:
            audit.findings.extend(step())
        except OSError as error:
            audit.errors.append(f"{name}: {error}")
    for risk in audit.accept(list(accepted_risks), datetime.now(UTC).date()):
        # On stderr, so it explains why a finding is back without changing the report.
        print(
            f"sitesentry: warning: the accepted risk for {risk.rule_id} "
            f"expired after {risk.expires}",
            file=sys.stderr,
        )
    return audit


def _old_version_check(host: str, name: str, version: ssl.TLSVersion):
    return tls.check_old_version(name, fetch.accepts_tls_version(host, version))
