import socket
import threading
import time

import pytest

from sitesentry import cli, fetch
from sitesentry.checks import mixed_content
from sitesentry.models import Response, Severity


def page(html, *headers, url="https://example.com/dir/", status=200, error=None):
    body = html if isinstance(html, bytes) else html.encode()
    return Response(url, status, headers, body, error)


def check(response):
    errors, notes = [], []
    findings = mixed_content.check(response, errors, notes)
    return findings, errors, notes


def found(html, *headers):
    findings, errors, _ = check(page(html, *headers))
    assert errors == []
    return {f.rule_id.rsplit("-", 1)[1]: (f.severity, f.detail) for f in findings}


@pytest.mark.parametrize(
    "tag",
    [
        '<script src="http://a.test/x"></script>',
        '<script type="module" src=" HTTP://a.test/x "></script>',
        '<script type="text/x-javascript" src="http://a.test/x"></script>',
        '<script type="Text/JavaScript1.5" src="http://a.test/x"></script>',
        '<link rel="Stylesheet" href="http://a.test/x">',
        '<iframe src="http://a.test/x"></iframe>',
        '<frame src="http://a.test/x">',
    ],
)
def test_active_content(tag):
    result = found(tag)
    assert set(result) == {"ACTIVE"}
    assert result["ACTIVE"][0] == Severity.MEDIUM
    assert "http://a.test/x" in result["ACTIVE"][1]


@pytest.mark.parametrize(
    "tag",
    [
        '<img src="http://a.test/x">',
        '<img srcset="/ok.png 1x, http://a.test/x 2x">',
        '<img srcset="/ok.png, http://a.test/x">',
        '<picture><source srcset="http://a.test/x"></picture>',
        '<input type="image" src="http://a.test/x">',
        '<video poster="http://a.test/x"></video>',
    ],
)
def test_passive_content(tag):
    result = found(tag)
    assert set(result) == {"PASSIVE"}
    assert result["PASSIVE"][0] == Severity.LOW
    assert "http://a.test/x" in result["PASSIVE"][1]


@pytest.mark.parametrize(
    "html",
    [
        '<script src="https://a.test/x"></script>',
        '<script src="//a.test/x"></script><img src="/x.png"><img src="data:,x">',
        '<a href="http://a.test/">link</a><link rel="canonical" href="http://a.test/">',
        '<!-- <script src="http://a.test/x"></script> -->',
        "<script>var s = '<img src=\"http://a.test/x\">';</script>",
        '<template><img src="http://a.test/x"></template>',
        '<textarea><img src="http://a.test/x"></textarea>',
        '<noscript><img src="http://a.test/x"></noscript>',
        '<iframe><img src="http://a.test/x"></iframe>',
        '<noframes><img src="http://a.test/x"></noframes>',
        '<iframe srcdoc="hi" src="http://a.test/x"></iframe>',
        '<script type="text/template" src="http://a.test/x"></script>',
        '<video><source srcset="http://a.test/x"></video>',
        '<img src="http://[broken">',
        '<img src="http://a.test/x',
    ],
)
def test_nothing_mixed(html):
    assert found(html) == {}


def test_a_huge_srcset_is_split_quickly():
    srcset = "x 1x," * 400_000 + "http://a.test/x"
    started = time.process_time()
    assert "http://a.test/x" in found(f'<img srcset="{srcset}">')["PASSIVE"][1]
    assert time.process_time() - started < 5


def test_base_href_applies_to_relative_addresses():
    result = found('<base href="http://a.test/"><base href="/"><script src="app.js"></script>')
    assert "http://a.test/app.js" in result["ACTIVE"][1]


def test_an_oversized_base_is_not_used():
    html = f'<base href="http://a.test/{"d/" * 2000}"><img src="x.png">'
    findings, errors, _ = check(page(html))
    assert findings == []
    assert "<base href> is too long" in errors[0]


def test_addresses_are_trimmed_and_counted_once():
    html = '<img src="http://user:pw@a.test/i?token=secret#frag">' * 2
    html += "".join(f'<img src="http://a.test/{n}">' for n in range(6))
    detail = found(html)["PASSIVE"][1]
    assert "http://a.test/i," in detail
    assert not any(secret in detail for secret in ("user", "pw@", "secret", "frag"))
    assert "and 2 more" in detail


def test_upgrade_insecure_requests_lowers_severity():
    csp = ("content-security-policy", "upgrade-insecure-requests")
    result = found('<script src="http://a.test/x"></script><img src="http://a.test/y">', csp)
    assert {severity for severity, _ in result.values()} == {Severity.INFO}


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('<img src="http://a.test/x">'.encode("utf-16"), "text/html"),
        (b'<img src="http://a.test/x">', "text/html; charset=no-such-thing"),
        (b'<img src="http://a.test/x">', "text/html; charset=punycode"),
        (b'<img src="http://a.test/x">', "text/html; charset=cp037"),
        ('<img src="http://a.test/x">'.encode("utf-16-le"), "text/html; charset=UTF-16"),
        (b'<img alt="\xe9" src="http://a.test/x">', 'TEXT/HTML; charset="iso-8859-1"'),
    ],
)
def test_encodings(body, content_type):
    findings, errors, _ = check(page(body, ("content-type", content_type)))
    assert [f.rule_id for f in findings] == ["CONTENT-MIXED-PASSIVE"]
    assert errors == []


@pytest.mark.parametrize(
    "response",
    [
        page("", url="http://example.com/"),
        page('<img src="http://a.test/x">', ("content-type", "application/json")),
    ],
)
def test_not_applicable_is_noted(response):
    findings, errors, notes = check(response)
    assert findings == errors == []
    assert "Mixed content wasn't checked" in notes[0]


@pytest.mark.parametrize(
    "response",
    [
        page("", status=403),
        page("", error="only the first 10 bytes of the page were checked"),
        page(b"\x1f\x8b", ("content-encoding", "gzip")),
    ],
)
def test_incomplete_check_is_reported(response):
    _, errors, _ = check(response)
    assert len(errors) == 1
    assert errors[0].startswith("Mixed content: ")


def test_findings_from_a_partial_page_are_kept():
    findings, errors, _ = check(page('<img src="http://a.test/x">', error="cut off"))
    assert findings and errors


@pytest.fixture
def serve(monkeypatch):
    """Answer one request on localhost with the given bytes."""
    monkeypatch.setenv("no_proxy", "*")
    listeners = []

    def start(reply):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def answer():
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(reply)

        threading.Thread(target=answer, daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}/"

    yield start
    for listener in listeners:
        listener.close()


OK = b"HTTP/1.1 200 OK\r\nConnection: close\r\n"


def test_body_is_read_only_on_request(serve):
    reply = OK + b"Content-Length: 5\r\n\r\nhello"
    assert fetch.fetch(serve(reply), read_body=True).body == b"hello"
    assert fetch.fetch(serve(reply)).body == b""


@pytest.mark.parametrize(("size", "complete"), [(10, True), (11, False)])
def test_body_is_capped(serve, monkeypatch, size, complete):
    monkeypatch.setattr(fetch, "MAX_BODY", 10)
    response = fetch.fetch(serve(OK + b"\r\n" + b"x" * size), read_body=True)
    assert response.body == b"x" * 10
    assert (response.body_error is None) is complete


@pytest.mark.parametrize(
    "reply",
    [
        OK + b"Content-Length: 50\r\n\r\nhello",
        OK + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    ],
)
def test_cut_off_body_is_an_error_that_keeps_the_headers(serve, reply):
    response = fetch.fetch(serve(reply), read_body=True)
    assert response.status == 200
    assert response.body_error


def test_slow_body_stops_at_the_deadline(serve, monkeypatch):
    clock = iter([0, fetch.TIMEOUT + 1])
    monkeypatch.setattr(fetch.time, "monotonic", lambda: next(clock, fetch.TIMEOUT + 1))
    response = fetch.fetch(serve(OK + b"\r\nhello"), read_body=True)
    assert "took over" in response.body_error


def test_partial_page_makes_the_audit_incomplete(monkeypatch, capsys):
    secure = page("", error="only part was read")
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: secure)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: fetch.TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])
    assert cli.main(["example.com"]) == 2
    assert "Mixed content: only part was read" in capsys.readouterr().out


def test_body_of_an_error_status_is_read(serve):
    reply = b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 4\r\n\r\ngone"
    response = fetch.fetch(serve(reply), read_body=True)
    assert (response.status, response.body, response.body_error) == (404, b"gone", None)
