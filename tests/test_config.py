import json
from datetime import UTC, date, datetime, timedelta

import pytest

from sitesentry import action, cli, config, fetch
from sitesentry.models import AcceptedRisk, Audit, Finding, Response, Severity, TlsInfo
from sitesentry.report import html, sarif, text
from sitesentry.report import json as json_report

TODAY = date(2030, 6, 15)


def finding(rule_id="HDR-NOSNIFF", severity=Severity.LOW):
    return Finding(rule_id, severity, f"title of {rule_id}", "detail", "fix")


def entry(rule="HDR-NOSNIFF", reason="we know", extra=""):
    return f'[[accept]]\nrule = "{rule}"\nreason = "{reason}"\n{extra}\n'


@pytest.fixture
def here(monkeypatch, tmp_path):
    """Run in an empty directory, so only this test's sitesentry.toml is read."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def site(monkeypatch):
    """Every check finishes. The worst findings are medium."""
    response = Response("https://example.com/", 200)
    monkeypatch.setattr(fetch, "fetch", lambda url, **_: response)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lambda name: [])


def audit_json(capsys, *args):
    code = cli.main(["example.com", "--format", "json", "--fail-on", "medium", *args])
    output = capsys.readouterr()
    return code, json.loads(output.out), output.err


def accept_everything(capsys):
    _, report, _ = audit_json(capsys)
    return "".join(entry(rule) for rule in sorted({f["rule_id"] for f in report["findings"]}))


def test_parse():
    risks = config.parse(entry(extra="expires = 2030-01-31") + entry("HDR-FRAMING"))
    assert risks == [
        AcceptedRisk("HDR-NOSNIFF", "we know", date(2030, 1, 31)),
        AcceptedRisk("HDR-FRAMING", "we know"),
    ]
    assert config.parse("") == []


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("[[accept]", "at line 1"),
        ("[[acept]]", "unknown setting: acept"),
        ("[accept]\nrule = 'HDR-NOSNIFF'", r"\[\[accept\]\] heading"),
        ("accept = ['HDR-NOSNIFF']", r"\[\[accept\]\] heading"),
        ("[[accept]]\nreason = 'x'", "rule must be a rule ID"),
        (entry("HDR-NOSNIF"), "rule must be a rule ID"),
        (entry("hdr-nosniff"), "rule must be a rule ID"),
        ("[[accept]]\nrule = ['HDR-NOSNIFF']\nreason = 'x'", "rule must be a rule ID"),
        ("[[accept]]\nrule = 'HDR-NOSNIFF'", "needs a reason"),
        (entry(reason="  "), "needs a reason"),
        (entry(reason="one\\ntwo"), "needs a reason"),
        ("[[accept]]\nrule = 'HDR-NOSNIFF'\nreason = 1", "needs a reason"),
        (entry(extra="expires = '2030-01-31'"), "expires must be a date"),
        (entry(extra="expires = 2030-01-31T00:00:00"), "expires must be a date"),
        (entry(extra="expires = 2030-02-30"), "at line 4"),
        (entry(extra="expiry = 2030-01-31"), "unknown key: expiry"),
        (entry() + entry(), "listed more than once"),
    ],
)
def test_parse_rejects(document, message):
    with pytest.raises(ValueError, match=message):
        config.parse(document)


def test_default_file_is_optional(here):
    assert config.load() == []
    (here / "sitesentry.toml").write_text(entry())
    assert config.load() == [AcceptedRisk("HDR-NOSNIFF", "we know")]


@pytest.mark.parametrize(
    "make",
    [
        lambda path: path.mkdir(),
        lambda path: path.write_bytes(b"\xff"),
        lambda path: path.write_text("nonsense"),
    ],
)
def test_unusable_default_file_is_an_error(here, make):
    make(here / "sitesentry.toml")
    with pytest.raises(ValueError, match="sitesentry.toml"):
        config.load()


def test_deeply_nested_file_is_an_error(here):
    (here / "sitesentry.toml").write_text("accept = " + "[" * 5000 + "]" * 5000)
    with pytest.raises(ValueError, match="nested too deeply"):
        config.load()


def test_oversized_file_is_an_error(here):
    (here / "sitesentry.toml").write_text(entry() + "#" * config.MAX_BYTES)
    with pytest.raises(ValueError, match="larger than 64 KiB"):
        config.load()


@pytest.mark.parametrize(
    ("days", "applies"), [(-1, False), (0, True), (1, True)], ids=["past", "today", "future"]
)
def test_expiry_includes_the_day(days, applies):
    audit = Audit("example.com", [finding()])
    risk = AcceptedRisk("HDR-NOSNIFF", "x", TODAY + timedelta(days))
    assert audit.accept([risk], TODAY) == ([] if applies else [risk])
    assert audit.findings == ([] if applies else [finding()])
    assert audit.accepted == ([(finding(), risk)] if applies else [])


def test_accepted_findings_do_not_fail_the_audit(here, site, capsys):
    (here / "sitesentry.toml").write_text(accept_everything(capsys))
    code, report, _ = audit_json(capsys)
    assert code == 0
    assert report["findings"] == []
    assert report["accepted"]
    assert {f["reason"] for f in report["accepted"]} == {"we know"}


def test_accepting_one_rule_leaves_the_others(here, site, capsys):
    (here / "other.toml").write_text(entry("DNS-SPF-MISSING"))
    code, report, _ = audit_json(capsys, "--config", "other.toml")
    assert code == 1
    assert [f["rule_id"] for f in report["accepted"]] == ["DNS-SPF-MISSING"]
    assert "DNS-SPF-MISSING" not in {f["rule_id"] for f in report["findings"]}


def test_expired_entry_fails_again_and_says_why(here, site, capsys):
    yesterday = datetime.now(UTC).date() - timedelta(days=1)
    (here / "sitesentry.toml").write_text(entry("DNS-SPF-MISSING", extra=f"expires = {yesterday}"))
    code, report, errors = audit_json(capsys)
    assert code == 1
    assert report["accepted"] == []
    assert "DNS-SPF-MISSING" in {f["rule_id"] for f in report["findings"]}
    assert f"DNS-SPF-MISSING expired after {yesterday}" in errors


def test_accepted_risks_do_not_complete_an_audit(here, site, monkeypatch, capsys):
    (here / "sitesentry.toml").write_text(accept_everything(capsys))

    def refuse(host):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(fetch, "inspect_tls", refuse)
    code, report, _ = audit_json(capsys)
    assert code == 2
    assert report["errors"]


@pytest.mark.parametrize("args", [[], ["--config", "missing.toml"]])
def test_bad_config_stops_before_any_request(here, monkeypatch, capsys, args):
    def request(*args, **kwargs):
        pytest.fail("made a request")

    for name in ("fetch", "inspect_tls", "accepts_tls_version", "lookup_txt"):
        monkeypatch.setattr(fetch, name, request)
    (here / "sitesentry.toml").write_text("nonsense")
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["example.com", *args])
    assert exit_info.value.code == 2
    assert (args[-1] if args else "sitesentry.toml") in capsys.readouterr().err


def accepted_audit(errors=()):
    high = finding("TLS-INVALID", Severity.HIGH)
    risk = AcceptedRisk("TLS-INVALID", "<b>test</b> {0} host", date(2030, 1, 31))
    return Audit("example.com", [finding()], list(errors), accepted=[(high, risk)])


def test_text_report_lists_accepted_risks_apart():
    report = text.render(accepted_audit())
    assert "Accepted risks:\n  [HIGH] title of TLS-INVALID (TLS-INVALID)" in report
    assert "Accepted (until 2030-01-31): <b>test</b> {0} host" in report
    assert report.endswith("Summary: 0 high, 0 medium, 1 low, 0 info, 1 accepted")


def test_json_report_has_the_reason_and_date():
    (accepted,) = json.loads(json_report.render(accepted_audit()))["accepted"]
    assert accepted["severity"] == "high"
    assert accepted["expires"] == "2030-01-31"


def test_html_report_escapes_the_reason():
    report = html.render(accepted_audit())
    assert "<h2>Accepted risks</h2>" in report
    assert "&lt;b&gt;test&lt;/b&gt;" in report
    assert "<b>test</b>" not in report
    assert "1 low, 0 info, 1 accepted" in report


@pytest.mark.parametrize(
    ("errors", "sentence"),
    [
        ((), "No findings other than the accepted risks."),
        (("TLS: refused",), "The checks that finished found nothing else."),
    ],
)
def test_html_report_with_only_accepted_risks(errors, sentence):
    audit = accepted_audit(errors)
    audit.findings = []
    assert sentence in html.render(audit)


def test_sarif_marks_suppressed_results():
    run = json.loads(sarif.render(accepted_audit()))["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["HDR-NOSNIFF"]["suppressions"] == []
    assert by_rule["TLS-INVALID"]["suppressions"] == [
        {"kind": "external", "status": "accepted", "justification": "<b>test</b> {0} host"}
    ]
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert all(ids[r["ruleIndex"]] == r["ruleId"] for r in run["results"])


def test_sarif_without_accepted_risks_has_no_suppressions():
    run = json.loads(sarif.render(Audit("example.com", [finding()])))["runs"][0]
    assert "suppressions" not in run["results"][0]


@pytest.fixture
def runner(here, monkeypatch):
    (here / "outputs").touch()
    monkeypatch.setenv("RUNNER_TEMP", str(here))
    monkeypatch.setenv("GITHUB_OUTPUT", str(here / "outputs"))
    monkeypatch.setenv("SITESENTRY_TARGET", "example.com")
    monkeypatch.setenv("SITESENTRY_FAIL_ON", "medium")
    return here


def test_action_reads_the_workspace_file(runner, site, capsys):
    (runner / "sitesentry.toml").write_text(accept_everything(capsys))
    assert action.main() == 0


def test_action_fails_without_outputs_on_a_bad_file(runner, site, capsys):
    (runner / "sitesentry.toml").write_text("nonsense")
    assert action.main() == 2
    assert (runner / "outputs").read_text() == ""
    assert "sitesentry.toml" in capsys.readouterr().err
