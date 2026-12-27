"""Certificate, protocol version and HTTPS redirect checks."""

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


def check_old_version(version: str, accepted: bool) -> list[Finding]:
    """Takes whether a handshake limited to TLS `version` succeeded."""
    if not accepted:
        return []
    return [
        Finding(
            "TLS-OLD-VERSION",
            Severity.MEDIUM,
            f"Server accepts TLS {version}",
            f"A handshake offering only TLS {version} succeeded. "
            "RFC 8996 says TLS 1.0 and 1.1 must not be used.",
            "Disable TLS 1.0 and 1.1 on the server or CDN, and require TLS 1.2 or newer.",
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
