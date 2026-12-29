"""SARIF 2.1.0 report, for GitHub code scanning and other SARIF viewers."""

import hashlib
import json
from urllib.parse import quote

from sitesentry import __version__
from sitesentry.models import Audit, Finding, Severity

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

# A rule describes every finding with its ID, so these leave out specifics
# such as cookie names.
RULES = {
    "CONTENT-MIXED-ACTIVE": "Page loads scripts, styles or frames over HTTP",
    "CONTENT-MIXED-PASSIVE": "Page loads images over HTTP",
    "COOKIE-HTTPONLY": "Session cookie is missing HttpOnly",
    "COOKIE-PREFIX": "Cookie breaks the rules for its name prefix",
    "COOKIE-SAMESITE": "Cookie does not set SameSite",
    "COOKIE-SAMESITE-NONE": "Cookie sets SameSite=None without Secure",
    "COOKIE-SECURE": "Cookie is missing Secure",
    "DNS-DKIM-INVALID": "DKIM record is invalid",
    "DNS-DKIM-MISSING": "No DKIM record for the selector",
    "DNS-DKIM-REVOKED": "DKIM key is revoked",
    "DNS-DKIM-WEAK-KEY": "DKIM RSA key is under 2048 bits",
    "DNS-DMARC-MISSING": "No usable DMARC record",
    "DNS-DMARC-NONE": "DMARC only monitors",
    "DNS-SPF-BROKEN-REFERENCE": "SPF include or redirect does not resolve",
    "DNS-SPF-LOOKUP-LIMIT": "SPF needs more than 10 DNS lookups",
    "DNS-SPF-LOOP": "SPF include or redirect loops",
    "DNS-SPF-MISSING": "No SPF record",
    "DNS-SPF-MULTIPLE": "More than one SPF record",
    "DNS-SPF-PASS-ALL": "SPF allows any sender",
    "HDR-CSP-INLINE": "CSP allows inline scripts",
    "HDR-CSP-MISSING": "No Content-Security-Policy",
    "HDR-CSP-WILDCARD": "CSP allows scripts from any host",
    "HDR-FRAMING": "Page can be framed by other sites",
    "HDR-HSTS-MISSING": "HSTS is not set",
    "HDR-HSTS-SHORT": "HSTS lifetime is short",
    "HDR-NOSNIFF": "MIME sniffing is not disabled",
    "HDR-REFERRER": "Referrer-Policy leaks full URLs",
    "HDR-SERVER-VERSION": "Server header shows a version",
    "TLS-EXPIRING": "TLS certificate expires soon",
    "TLS-INVALID": "TLS certificate failed verification",
    "TLS-NO-REDIRECT": "HTTP does not redirect to HTTPS",
    "TLS-OLD-VERSION": "Server accepts TLS 1.0 or 1.1",
}


def render(audit: Audit) -> str:
    findings = audit.sorted_findings()
    # Sorted by severity, so the first finding for an ID is its most severe.
    worst: dict[str, Finding] = {}
    for finding in findings:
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
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)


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
