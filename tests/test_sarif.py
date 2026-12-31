import json
import re
from pathlib import Path

from sitesentry import cli, fetch
from sitesentry.checks import cookies
from sitesentry.models import Audit, Finding, Response, Severity
from sitesentry.report import sarif
from sitesentry.rules import RULES


def finding(rule_id="HDR-NOSNIFF", severity=Severity.LOW, title="title", detail="detail"):
    return Finding(rule_id, severity, title, detail, "fix")


def run_of(audit):
    document = json.loads(sarif.render(audit))
    assert document["version"] == "2.1.0"
    assert document["$schema"] == sarif.SCHEMA
    (run,) = document["runs"]
    return run


def test_empty_audit():
    run = run_of(Audit("example.com"))
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["invocations"] == [{"executionSuccessful": True, "toolExecutionNotifications": []}]


def test_severity_mapping():
    findings = [
        finding("A", Severity.INFO),
        finding("B", Severity.LOW),
        finding("C", Severity.MEDIUM),
        finding("D", Severity.HIGH),
    ]
    run = run_of(Audit("example.com", findings))
    assert [(r["ruleId"], r["level"]) for r in run["results"]] == [
        ("D", "error"),
        ("C", "warning"),
        ("B", "note"),
        ("A", "note"),
    ]
    rules = run["tool"]["driver"]["rules"]
    scores = {r["id"]: r["properties"].get("security-severity") for r in rules}
    assert scores == {"A": None, "B": "2.0", "C": "5.0", "D": "8.0"}


def test_one_rule_per_id_scored_by_its_worst_finding():
    headers = (("set-cookie", "theme=dark"), ("set-cookie", "sessionid=x"))
    findings = cookies.check(Response("https://example.com/", 200, headers))
    run = run_of(Audit("example.com", findings))
    rules = run["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert sorted(ids) == ["COOKIE-HTTPONLY", "COOKIE-SAMESITE", "COOKIE-SECURE"]
    assert all(ids[r["ruleIndex"]] == r["ruleId"] for r in run["results"])
    secure = rules[ids.index("COOKIE-SECURE")]
    assert secure["properties"]["security-severity"] == "5.0"
    assert secure["shortDescription"]["text"] == "Cookie is missing Secure"
    fingerprints = {r["partialFingerprints"]["primaryLocationLineHash"] for r in run["results"]}
    assert len(fingerprints) == len(findings) == 5


def test_fingerprint_ignores_changing_detail():
    def fingerprint(detail):
        (result,) = run_of(Audit("example.com", [finding(detail=detail)]))["results"]
        return result["partialFingerprints"]

    assert fingerprint("expires in 9 days") == fingerprint("expires in 8 days")


def test_location_is_a_relative_uri():
    (result,) = run_of(Audit("::1", [finding()]))["results"]
    (location,) = result["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "%3A%3A1"


def test_hostile_text_cannot_form_links_or_control_codes():
    hostile = finding(detail="nginx/1 [click](https://evil.example) \x1b[31m \\")
    (result,) = run_of(Audit("example.com", [hostile]))["results"]
    text = result["message"]["text"]
    assert "\\[click\\](https://evil.example)" in text
    assert "\x1b" not in text
    assert text.count("\\\\") == 1


def test_incomplete_audit_is_not_a_success():
    run = run_of(Audit("example.com", errors=["TLS: connection refused"]))
    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is False
    (notification,) = invocation["toolExecutionNotifications"]
    assert notification["level"] == "error"
    assert "TLS: connection refused" in notification["message"]["text"]


def test_every_rule_in_the_checks_is_described():
    source = "".join(p.read_text() for p in Path(cookies.__file__).parent.glob("*.py"))
    used = set(re.findall(r'"((?:CONTENT|COOKIE|DNS|HDR|TLS)-[A-Z-]+)"', source))
    assert used == set(RULES)


def test_cli_writes_sarif_and_keeps_exit_code(monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    for name in ("fetch", "inspect_tls", "accepts_tls_version", "lookup_txt"):
        monkeypatch.setattr(fetch, name, refuse)
    assert cli.main(["example.com", "--format", "sarif"]) == 2
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False


def test_braces_are_not_read_as_placeholders():
    hostile = finding(detail="nginx/1 {0}")
    audit = Audit("example.com", [hostile], errors=["DNS: {1}"])
    run = run_of(audit)
    assert "nginx/1 {{0}}" in run["results"][0]["message"]["text"]
    (notification,) = run["invocations"][0]["toolExecutionNotifications"]
    assert "{{1}}" in notification["message"]["text"]


def test_has_the_properties_github_requires():
    run = run_of(Audit("example.com", [finding()]))
    (rule,) = run["tool"]["driver"]["rules"]
    for name in ("shortDescription", "fullDescription", "help"):
        assert rule[name]["text"]
    (result,) = run["results"]
    region = result["locations"][0]["physicalLocation"]["region"]
    assert set(region) == {"startLine", "startColumn", "endLine", "endColumn"}
