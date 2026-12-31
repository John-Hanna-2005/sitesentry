import json
import sys

import pytest

from sitesentry import action, audit, fetch
from sitesentry.models import Response, TlsInfo


@pytest.fixture
def runner(monkeypatch, tmp_path):
    """The environment action.yml sets up. Returns a function to read the outputs."""
    output = tmp_path / "outputs"
    output.touch()
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("SITESENTRY_TARGET", "example.com")
    monkeypatch.setenv("SITESENTRY_FAIL_ON", "high")
    return lambda: dict(line.split("=", 1) for line in output.read_text().splitlines())


@pytest.fixture
def site(monkeypatch):
    """Every check finishes. The worst findings are medium."""
    response = Response("https://example.com/", 200)
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: response)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])


def refuse(*args, **kwargs):
    raise ConnectionRefusedError("connection refused")


def sarif_run(path):
    with open(path, encoding="utf-8") as report:
        return json.load(report)["runs"][0]


@pytest.mark.parametrize(("fail_on", "code"), [("high", 0), ("medium", 1)])
def test_complete_audit_follows_fail_on(runner, site, monkeypatch, fail_on, code):
    monkeypatch.setenv("SITESENTRY_FAIL_ON", fail_on)
    assert action.main() == code
    outputs = runner()
    assert outputs["complete"] == "true"
    assert sarif_run(outputs["sarif-file"])["results"]


def test_unfinished_check_is_incomplete_and_fails(runner, site, monkeypatch):
    monkeypatch.setattr(fetch, "inspect_tls", refuse)
    assert action.main() == 2
    outputs = runner()
    assert outputs["complete"] == "false"
    assert sarif_run(outputs["sarif-file"])["invocations"][0]["executionSuccessful"] is False


def test_findings_do_not_hide_an_unfinished_check(runner, site, monkeypatch):
    monkeypatch.setattr(fetch, "inspect_tls", refuse)
    monkeypatch.setenv("SITESENTRY_FAIL_ON", "medium")
    assert action.main() == 1
    assert runner()["complete"] == "false"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SITESENTRY_TARGET", ""),
        ("SITESENTRY_TARGET", "https://example.com:8443"),
        ("SITESENTRY_FAIL_ON", "critical"),
        ("SITESENTRY_FAIL_ON", ""),
    ],
)
def test_bad_input_fails_without_outputs(runner, site, monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    assert action.main() == 2
    assert runner() == {}
    assert "sitesentry: error:" in capsys.readouterr().err


def test_unwritable_report_fails_without_outputs(runner, site, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "missing"))
    assert action.main() == 2
    assert runner() == {}
    assert "cannot write the report" in capsys.readouterr().err


def test_two_audits_keep_separate_reports(runner, site):
    action.main()
    first = runner()["sarif-file"]
    action.main()
    assert runner()["sarif-file"] != first


def test_site_text_is_printed_with_log_commands_off(runner, site, monkeypatch, capsys):
    headers = (("set-cookie", "##[error]spoofed=1"),)
    response = Response("https://example.com/", 200, headers)
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: response)
    action.main()
    lines = capsys.readouterr().out.splitlines()
    token = lines[0].removeprefix("::stop-commands::")
    assert token != lines[0]
    assert lines[-1] == f"::{token}::"
    assert any("##[error]spoofed" in line for line in lines[1:-1])


@pytest.mark.parametrize("error", [ValueError, RuntimeError])
def test_error_from_the_audit_is_printed_with_log_commands_off(runner, monkeypatch, capfd, error):
    def fail(target, **_):
        raise error("##[error]spoofed")

    monkeypatch.setattr(audit, "run", fail)
    # One stream, to see the order the runner would.
    monkeypatch.setattr("sys.stderr", sys.stdout)
    assert action.main() == 2
    assert runner() == {}
    lines = capfd.readouterr().out.splitlines()
    token = lines[0].removeprefix("::stop-commands::")
    assert lines[-1] == f"::{token}::"
    assert any("##[error]spoofed" in line for line in lines[1:-1])
