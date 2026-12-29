from datetime import UTC, datetime
from html.parser import HTMLParser

from sitesentry import cli, fetch
from sitesentry.models import Audit, Finding, Response, Severity, TlsInfo
from sitesentry.report import html

HOSTILE = '"><script>alert(1)</script><img src=//evil.example onerror=alert(2)>&amp;'
ALLOWED_TAGS = set(
    "html head meta title style body h1 h2 h3 p section ul li article strong".split()
)


class Page(HTMLParser):
    """Collects what a browser would see in the report."""

    def __init__(self, source):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.text = ""
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text += data


def assert_inert(source):
    """No markup of the site's own, and nothing that would load from elsewhere."""
    for tag, attributes in Page(source).tags:
        assert tag in ALLOWED_TAGS
        assert set(attributes) <= {"lang", "charset", "http-equiv", "content", "name", "class"}
    assert "url(" not in html.STYLE
    assert "@import" not in html.STYLE


def finding(severity=Severity.LOW, title="title", detail="detail", rule_id="X"):
    return Finding(rule_id, severity, title, detail, "fix")


def test_hostile_headers_stay_text(monkeypatch, capsys):
    headers = (
        ("server", f"nginx/1 {HOSTILE}"),
        ("set-cookie", "<iframe>=secret-value"),
    )
    response = Response(f"http://example.com/{HOSTILE}", 200, headers)
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: response)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])
    assert cli.main(["example.com", "--format", "html"]) == 1
    source = capsys.readouterr().out
    assert_inert(source)
    policy = {"http-equiv": "Content-Security-Policy", "content": html.POLICY}
    assert ("meta", policy) in Page(source).tags
    assert html.POLICY.startswith("default-src 'none';")
    text = Page(source).text
    assert f"nginx/1 {HOSTILE}" in text
    assert f"ended at http://example.com/{HOSTILE}." in text
    assert "Cookie '<iframe>' is missing Secure" in text
    assert "secret-value" not in source


def test_every_field_is_escaped():
    hostile = Finding(HOSTILE, Severity.HIGH, HOSTILE, HOSTILE, HOSTILE)
    source = html.render(Audit(HOSTILE, [hostile], errors=[HOSTILE]))
    assert_inert(source)
    assert "<script" not in source
    # Title, heading, error, and the finding's title, detail, fix and rule ID.
    assert Page(source).text.count(HOSTILE) == 7


def test_control_characters_are_dropped_and_output_is_ascii():
    source = html.render(Audit("bücher.example", [finding(detail="a\x00\x1b\u202eb é")]))
    assert source.isascii()
    text = Page(source).text
    assert "bücher.example" in text
    assert "ab é" in text


def test_findings_are_listed_worst_first_with_counts():
    findings = [finding(Severity.LOW, "minor"), finding(Severity.HIGH, "major")]
    now = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    text = Page(html.render(Audit("example.com", findings), now)).text
    assert "Summary: 1 high, 0 medium, 1 low, 0 info" in text
    assert text.index("HIGH: major") < text.index("LOW: minor")
    assert "Generated 2026-01-02 03:04 UTC" in text
    assert "Incomplete audit" not in text


def test_complete_audit_without_findings():
    assert "No findings." in Page(html.render(Audit("example.com"))).text


def test_incomplete_audit_never_reads_as_a_pass():
    text = Page(html.render(Audit("example.com", errors=["TLS: connection refused"]))).text
    assert "Incomplete audit" in text
    assert "TLS: connection refused" in text
    assert "No findings." not in text


def test_cli_writes_the_report_to_a_file(monkeypatch, tmp_path):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    for name in ("fetch", "inspect_tls", "accepts_tls_version", "lookup_txt"):
        monkeypatch.setattr(fetch, name, refuse)
    path = tmp_path / "report.html"
    assert cli.main(["example.com", "--format", "html", "--output", str(path)]) == 2
    source = path.read_text(encoding="utf-8")
    assert source.startswith("<!doctype html>")
    assert "Incomplete audit" in source
