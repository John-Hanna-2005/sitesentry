"""SARIF 2.1.0 report, for GitHub code scanning and other SARIF viewers."""

import hashlib
import json
from urllib.parse import quote

from sitesentry import __version__
from sitesentry.models import AcceptedRisk, Audit, Finding, Severity
from sitesentry.rules import RULES

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
HOMEPAGE = "https://github.com/John-Hanna-2005/sitesentry"

LEVELS = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub reads 7.0-8.9 as high, 4.0-6.9 as medium and 0.1-3.9 as low.
# Informational findings get no score.
SECURITY_SEVERITY = {Severity.HIGH: "8.0", Severity.MEDIUM: "5.0", Severity.LOW: "2.0"}


def render(audit: Audit) -> str:
    accepted = audit.sorted_accepted()
    findings = audit.sorted_findings() + [f for f, _ in accepted]
    # Sorted by severity, so the first finding for an ID is its most severe.
    worst: dict[str, Finding] = {}
    for finding in sorted(findings, key=lambda f: -f.severity):
        worst.setdefault(finding.rule_id, finding)
    rule_index = {rule_id: index for index, rule_id in enumerate(worst)}
    # A website has no source file. Code scanning needs a relative path, so
    # the hostname stands in for one.
    location = {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(audit.target, safe="")},
            # GitHub lists all four as required.
            "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
        }
    }
    run = {
        "tool": {
            "driver": {
                "name": "SiteSentry",
                "version": __version__,
                "informationUri": HOMEPAGE,
                "rules": [_rule(f) for f in worst.values()],
            }
        },
        # A check that couldn't finish makes the run unsuccessful, so an empty
        # result list can't be read as a pass.
        "invocations": [
            {
                "executionSuccessful": not audit.errors,
                "toolExecutionNotifications": [
                    {
                        "level": "error",
                        "message": {"text": _plain(f"Check could not finish: {error}")},
                    }
                    for error in audit.errors
                ]
                + [{"level": "note", "message": {"text": _plain(note)}} for note in audit.notes],
            }
        ],
        "results": [
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": LEVELS[f.severity],
                "message": {"text": _plain(f"{f.title}. {f.detail} Fix: {f.fix}")},
                "locations": [location],
                # Keeps two findings of one rule apart, and each one stable
                # between runs.
                "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
            }
            for f in findings
        ],
    }
    if accepted:
        # SARIF 2.1.0, section 3.27.23: if one result says whether it's
        # suppressed, all of them must.
        reasons = [None] * len(audit.findings) + [risk for _, risk in accepted]
        for result, risk in zip(run["results"], reasons, strict=True):
            result["suppressions"] = _suppressions(risk)
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)


def _suppressions(risk: AcceptedRisk | None) -> list[dict]:
    if risk is None:
        return []
    return [{"kind": "external", "status": "accepted", "justification": risk.reason}]


def _rule(finding: Finding) -> dict:
    title = RULES.get(finding.rule_id, finding.rule_id)
    properties: dict = {"tags": ["security"]}
    if finding.severity in SECURITY_SEVERITY:
        properties["security-severity"] = SECURITY_SEVERITY[finding.severity]
    return {
        "id": finding.rule_id,
        "shortDescription": {"text": title},
        # GitHub requires this and shows it next to each result.
        "fullDescription": {"text": _plain(f"{title}. {finding.fix}")},
        "help": {"text": _plain(finding.fix)},
        "defaultConfiguration": {"level": LEVELS[finding.severity]},
        "properties": properties,
    }


def _plain(text: str) -> str:
    """Make text from the audited site safe to use in a SARIF message."""
    text = "".join(c for c in text if c.isprintable())
    # Unescaped brackets can form links, and single braces mark placeholders
    # (SARIF 2.1.0, sections 3.11.6 and 3.11.5).
    text = text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return text.replace("{", "{{").replace("}", "}}")


def _fingerprint(finding: Finding) -> str:
    return hashlib.sha256(f"{finding.rule_id}\n{finding.title}".encode()).hexdigest()
