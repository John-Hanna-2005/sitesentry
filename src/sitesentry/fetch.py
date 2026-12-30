"""All network access lives here, so the checks can be tested offline."""

import http.client
import socket
import ssl
import time
import urllib.error
import urllib.request
import warnings
from datetime import UTC, datetime

import dns.exception
import dns.resolver

from sitesentry import __version__
from sitesentry.models import Response, TlsInfo

TIMEOUT = 10
# Enough for a large home page, and a limit on what a hostile server can make us hold.
MAX_BODY = 2 * 1024 * 1024
USER_AGENT = f"sitesentry/{__version__}"
# What shows that the server, and not something on this side, turned a version
# down: its protocol_version alert, or an answer using a version not offered.
VERSION_REFUSALS = {"TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL"}


def fetch(url: str, read_body: bool = False) -> Response:
    """GET a URL, following redirects. An HTTP error status is still a result.

    With `read_body`, up to MAX_BODY bytes of the page are kept.
    """
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"unsupported URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    try:
        raw = urllib.request.urlopen(request, timeout=TIMEOUT)  # noqa: S310
    except urllib.error.HTTPError as error:
        raw = error
    except (http.client.HTTPException, ValueError) as error:
        # A broken reply or redirect raises these. To callers it is a failed
        # request like any other.
        raise OSError(f"bad response: {error!r}") from error
    with raw:
        headers = tuple((key.lower(), value) for key, value in raw.headers.items())
        body, body_error = _read_body(raw) if read_body else (b"", None)
        return Response(raw.url, raw.status, headers, body, body_error)


def _read_body(raw) -> tuple[bytes, str | None]:
    """Read the body, and say why if that isn't all of it.

    A failure here is returned, not raised, so the headers can still be checked.
    """
    body = bytearray()
    # The socket timeout restarts with every packet, so bound the whole read too.
    deadline = time.monotonic() + TIMEOUT
    try:
        while len(body) <= MAX_BODY:
            if time.monotonic() > deadline:
                return bytes(body), f"reading the page took over {TIMEOUT} seconds"
            chunk = raw.read1(65536)
            if not chunk:
                # read1 doesn't raise when a connection closes early.
                if getattr(raw, "length", None):
                    return bytes(body), "the connection closed before the whole page arrived"
                return bytes(body), None
            body += chunk
    except (OSError, http.client.HTTPException) as error:
        return bytes(body), f"the page could not be read: {error!r}"
    return bytes(body[:MAX_BODY]), f"only the first {MAX_BODY} bytes of the page were checked"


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


def accepts_tls_version(host: str, version: ssl.TLSVersion, port: int = 443) -> bool:
    """Offer only `version` in one handshake, and say whether the server took it.

    Raises OSError if that couldn't be established, including when the local
    OpenSSL can't offer the version.
    """
    try:
        context = _single_version_context(version)
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError as error:
        if getattr(error, "reason", None) in VERSION_REFUSALS:
            return False
        raise OSError(f"not tested: {error}") from error
    except (OSError, ValueError) as error:
        raise OSError(f"not tested: {error}") from error


def _single_version_context(version: ssl.TLSVersion) -> ssl.SSLContext:
    """A context for asking which versions a server speaks. Nothing is sent over it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # The certificate is checked by inspect_tls. Verifying it here would leave
    # servers with a bad one untested.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Current OpenSSL only offers TLS 1.0 and 1.1 at security level 0.
    context.set_ciphers("ALL:@SECLEVEL=0")
    # OpenSSL 3 drops servers without secure renegotiation (RFC 5746), which old
    # servers may lack. Python only names this option from 3.12.
    context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    with warnings.catch_warnings():
        # Python deprecates naming the old versions, which is the point here.
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = version
        context.maximum_version = version
    return context


def lookup_txt(name: str) -> list[str]:
    """Return TXT records, or [] if there are none. Other failures raise OSError."""
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as error:
        raise OSError(f"DNS lookup failed for {name}: {error}") from error
    return [b"".join(record.strings).decode("utf-8", "replace") for record in answers]
