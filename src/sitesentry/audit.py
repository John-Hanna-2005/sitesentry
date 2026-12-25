"""Runs every check against one site."""

from urllib.parse import urlsplit

from sitesentry import fetch
from sitesentry.checks import cookies, email_dns, headers, tls
from sitesentry.models import Audit


def normalize_target(target: str) -> str:
    """Turn a domain or URL into a bare hostname."""
    parts = urlsplit(target if "://" in target else f"https://{target}")
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"not a website address: {target}")
    if parts.port not in {None, 80, 443}:
        raise ValueError("custom ports are not supported yet")
    return parts.hostname


def run(target: str, email_domain: str | None = None) -> Audit:
    host = normalize_target(target)
    audit = Audit(target=host)

    def https_checks():
        response = fetch.fetch(f"https://{host}/")
        return [*headers.check(response), *cookies.check(response)]

    steps = {
        "TLS": lambda: tls.check(fetch.inspect_tls(host)),
        "HTTPS": https_checks,
        "HTTP redirect": lambda: tls.check_redirect(fetch.fetch(f"http://{host}/")),
        "Email DNS": lambda: email_dns.check(
            email_domain or host.removeprefix("www."), fetch.lookup_txt, audit.errors
        ),
    }
    # One failed step shouldn't hide the others, but it must show in the report.
    for name, step in steps.items():
        try:
            audit.findings.extend(step())
        except OSError as error:
            audit.errors.append(f"{name}: {error}")
    return audit
