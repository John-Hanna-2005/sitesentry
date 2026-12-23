"""All network access lives here, so the checks can be tested offline."""

import socket
import ssl
import urllib.error
import urllib.request
from datetime import UTC, datetime

import dns.exception
import dns.resolver

from sitesentry import __version__
from sitesentry.models import Response, TlsInfo

TIMEOUT = 10
USER_AGENT = f"sitesentry/{__version__}"


def fetch(url: str) -> Response:
    """GET a URL, following redirects. An HTTP error status is still a result."""
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"unsupported URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    try:
        raw = urllib.request.urlopen(request, timeout=TIMEOUT)  # noqa: S310
    except urllib.error.HTTPError as error:
        raw = error
    with raw:
        headers = tuple((key.lower(), value) for key, value in raw.headers.items())
        return Response(url=raw.url, status=raw.status, headers=headers)


def inspect_tls(host: str, port: int = 443) -> TlsInfo:
    """Handshake with verification on. Connection problems raise OSError."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        try:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                certificate = tls.getpeercert() or {}
                protocol = tls.version()
        except ssl.SSLCertVerificationError as error:
            return TlsInfo(error=error.verify_message)
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate["notAfter"]), UTC)
    return TlsInfo(protocol=protocol, expires=expires)


def lookup_txt(name: str) -> list[str]:
    """Return TXT records, or [] if there are none. Other failures raise OSError."""
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as error:
        raise OSError(f"DNS lookup failed for {name}: {error}") from error
    return [b"".join(record.strings).decode("utf-8", "replace") for record in answers]
