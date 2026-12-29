import json

import pytest

from sitesentry import audit, cli, fetch
from sitesentry.models import Audit, Finding, Response, Severity, TlsInfo
from sitesentry.report import text


@pytest.fixture
def healthy_site(monkeypatch):
    secure = Response(
        url="https://example.com/",
        status=200,
        headers=(
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", "default-src 'self'; frame-ancestors 'self'"),
            ("x-content-type-options", "nosniff"),
        ),
    )
    zone = {"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"]}
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: secure)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", zone.__getitem__)


@pytest.mark.parametrize("target", ["example.com", "https://example.com/a?b=c", "EXAMPLE.com"])
def test_normalize_target(target):
    assert audit.normalize_target(target) == "example.com"


@pytest.mark.parametrize("target", ["ftp://example.com", "https://", "example.com:8443"])
def test_rejects_bad_targets(target):
    with pytest.raises(ValueError):
        audit.normalize_target(target)


def test_healthy_site_passes(healthy_site, capsys):
    assert cli.main(["www.example.com", "--format", "json", "--fail-on", "info"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_failed_step_is_reported_and_others_still_run(healthy_site, monkeypatch, capsys):
    def refuse(host):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(fetch, "inspect_tls", refuse)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])
    assert cli.main(["example.com"]) == 2
    output = capsys.readouterr().out
    assert "TLS: connection refused" in output
    assert "DNS-SPF-MISSING" in output


def test_fail_on_threshold(healthy_site, monkeypatch):
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])
    assert cli.main(["example.com"]) == 0
    assert cli.main(["example.com", "--fail-on", "medium"]) == 1


def test_text_report_strips_terminal_escapes():
    finding = Finding("X", Severity.INFO, "title", "evil \x1b[31m value", "fix")
    assert "\x1b" not in text.render(Audit("example.com", [finding]))
