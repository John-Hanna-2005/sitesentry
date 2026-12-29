import pytest

from sitesentry import cli, fetch
from sitesentry.models import Response, TlsInfo


@pytest.fixture
def unreachable_site(monkeypatch):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    for name in ("fetch", "inspect_tls", "accepts_tls_version", "lookup_txt"):
        monkeypatch.setattr(fetch, name, refuse)


@pytest.fixture
def bare_site(monkeypatch):
    """Every check finishes, and several find something."""
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: Response("http://example.com/", 200))
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])


def test_output_writes_the_file_and_keeps_exit_code(unreachable_site, tmp_path, capsys):
    path = tmp_path / "report.txt"
    path.write_text("old report")
    assert cli.main(["example.com", "--output", str(path)]) == 2
    assert capsys.readouterr().out == ""
    report = path.read_text(encoding="utf-8")
    assert "old report" not in report
    assert "TLS: connection refused" in report


@pytest.mark.parametrize("name", ["missing/report.txt", "."])
def test_unwritable_output_is_not_a_pass(bare_site, tmp_path, capsys, name):
    assert cli.main(["example.com", "--output", str(tmp_path / name)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot write the report" in captured.err


@pytest.mark.parametrize("report_format", ["text", "json", "sarif", "html"])
def test_nameless_cookie_value_is_not_reported(monkeypatch, capsys, report_format):
    # With no "=", browsers read the whole string as the value of an unnamed cookie.
    headers = (("set-cookie", "s3cretvalue; Path=/"),)
    response = Response("https://example.com/", 200, headers)
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: response)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])
    cli.main(["example.com", "--format", report_format])
    report = capsys.readouterr().out
    assert "COOKIE-SECURE" in report or "missing Secure" in report
    assert "s3cretvalue" not in report
