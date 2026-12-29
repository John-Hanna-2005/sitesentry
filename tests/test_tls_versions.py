"""Old TLS version probing, against servers on the loopback interface."""

import contextlib
import json
import shutil
import socket
import ssl
import subprocess
import threading
import warnings

import pytest

from sitesentry import audit, cli, fetch
from sitesentry.checks import tls
from sitesentry.models import Response, Severity, TlsInfo

OLD = [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1]

# TLS records a server might answer a ClientHello with.
ALERT_PROTOCOL_VERSION = bytes.fromhex("15030100020246")
ALERT_HANDSHAKE_FAILURE = bytes.fromhex("15030100020228")
# A ServerHello choosing TLS 1.2, which a TLS 1.0 client didn't offer.
SERVER_HELLO_1_2 = bytes.fromhex("160303002a020000260303" + "11" * 32 + "00002f00")
# A ServerHello choosing TLS 1.0, without the RFC 5746 renegotiation extension.
LEGACY_SERVER_HELLO_1_0 = bytes.fromhex("160301002a020000260301" + "11" * 32 + "00002f00")


@contextlib.contextmanager
def server(handle):
    """Accept one connection on a free port and pass it to `handle`."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)

        def serve():
            with contextlib.suppress(OSError):
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    handle(connection)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            thread.join()


def reply(data):
    def handle(connection):
        connection.recv(65536)
        connection.sendall(data)

    return handle


def probe(handle, version=ssl.TLSVersion.TLSv1):
    with server(handle) as port:
        return fetch.accepts_tls_version("127.0.0.1", version, port)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A throwaway self-signed certificate, made for this run."""
    if shutil.which("openssl") is None:
        pytest.skip("needs the openssl command to make a certificate")
    directory = tmp_path_factory.mktemp("cert")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(  # noqa: S603
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"]  # noqa: S607
        + ["-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        check=True,
        capture_output=True,
    )
    return cert, key


@pytest.mark.parametrize("version", OLD)
def test_server_that_speaks_the_version_is_detected(certificate, version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = context.maximum_version = version

    def handshake(connection):
        with context.wrap_socket(connection, server_side=True):
            pass

    # The certificate is self-signed, so this also shows it doesn't need to verify.
    assert probe(handshake, version) is True


@pytest.mark.parametrize("answer", [ALERT_PROTOCOL_VERSION, SERVER_HELLO_1_2])
def test_server_that_turns_the_version_down(answer):
    assert probe(reply(answer)) is False


@pytest.mark.parametrize(
    "answer",
    [ALERT_HANDSHAKE_FAILURE, b"HTTP/1.1 400 Bad Request\r\n\r\n", b""],
    ids=["handshake-failure", "not-tls", "closed"],
)
def test_unclear_answer_is_not_a_refusal(answer):
    with pytest.raises(OSError, match="not tested"):
        probe(reply(answer))


def test_server_without_secure_renegotiation_is_not_dropped():
    # The server stops after its hello, so the handshake still can't finish.
    # It must fail for that reason, not because the client refused the server.
    with pytest.raises(OSError) as raised:
        probe(reply(LEGACY_SERVER_HELLO_1_0))
    assert "renegotiation" not in str(raised.value).lower()


@pytest.mark.parametrize(
    "error",
    [ssl.SSLError("no ciphers available"), ValueError("Unsupported protocol version")],
)
def test_version_the_local_library_cannot_offer_is_not_tested(monkeypatch, error):
    def cannot(version):
        raise error

    monkeypatch.setattr(fetch, "_single_version_context", cannot)
    with pytest.raises(OSError, match="not tested"):
        fetch.accepts_tls_version("127.0.0.1", ssl.TLSVersion.TLSv1)


def test_finding():
    assert tls.check_old_version("1.0", False) == []
    (finding,) = tls.check_old_version("1.1", True)
    assert finding.rule_id == "TLS-OLD-VERSION"
    assert finding.severity == Severity.MEDIUM
    assert "TLS 1.1" in finding.title


@pytest.fixture
def quiet_site(monkeypatch):
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: Response("https://example.com/", 200))
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])


def test_each_old_version_is_asked_about_once(quiet_site, monkeypatch):
    asked = []
    monkeypatch.setattr(
        fetch, "accepts_tls_version", lambda host, version: asked.append(version) or True
    )
    result = audit.run("example.com")
    assert asked == OLD
    titles = [f.title for f in result.findings if f.rule_id == "TLS-OLD-VERSION"]
    assert titles == ["Server accepts TLS 1.0", "Server accepts TLS 1.1"]


def test_untested_version_makes_the_audit_incomplete(quiet_site, monkeypatch, capsys):
    def accepts(host, version):
        if version == ssl.TLSVersion.TLSv1:
            raise OSError("not tested: no protocols available")
        return True

    monkeypatch.setattr(fetch, "accepts_tls_version", accepts)
    assert cli.main(["example.com", "--format", "json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["errors"] == ["TLS 1.0: not tested: no protocols available"]
    assert "TLS-OLD-VERSION" in {f["rule_id"] for f in report["findings"]}
