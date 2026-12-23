"""Certificate and HTTPS redirect checks."""

from datetime import UTC, datetime

from sitesentry.models import Finding, Response, Severity, TlsInfo


def check(tls: TlsInfo, now: datetime | None = None) -> list[Finding]:
    if tls.error:
        return [
            Finding(
                "TLS-INVALID",
                Severity.HIGH,
                "TLS certificate failed verification",
                tls.error,
                "Install a valid certificate for this hostname, with its full chain.",
            )
        ]
    if tls.expires is None:
        return []
    days = (tls.expires - (now or datetime.now(UTC))).days
    if days >= 14:
        return []
    return [
        Finding(
            "TLS-EXPIRING",
            Severity.HIGH if days < 3 else Severity.MEDIUM,
            "TLS certificate expires soon",
            f"It expires in {days} days, on {tls.expires:%Y-%m-%d}.",
            "Renew it, and check that automatic renewal is working.",
        )
    ]


def check_redirect(http_response: Response) -> list[Finding]:
    """Takes the final response to a plain http:// request."""
    if http_response.url.startswith("https://"):
        return []
    return [
        Finding(
            "TLS-NO-REDIRECT",
            Severity.HIGH,
            "HTTP does not redirect to HTTPS",
            f"A plain HTTP request ended at {http_response.url}.",
            "Redirect every http:// URL to https:// with a 301 or 308.",
        )
    ]
