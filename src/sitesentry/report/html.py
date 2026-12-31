"""Self-contained HTML report, for reading in a browser or printing."""

from datetime import UTC, datetime
from html import escape

from sitesentry.models import AcceptedRisk, Audit, Finding, Severity

# Everything is inline, so opening the report never makes a request. The policy
# makes the browser enforce that.
POLICY = "default-src 'none'; style-src 'unsafe-inline'"

# Severity is always written out, so color is never the only signal. Borders
# carry it because browsers leave backgrounds out of print by default.
STYLE = """
body { font: 16px/1.5 system-ui, sans-serif; color: #1a1a1a; background: #fff;
  max-width: 46rem; margin: 0 auto; padding: 1rem; overflow-wrap: anywhere; }
h1 { font-size: 1.5rem; line-height: 1.25; }
h2 { font-size: 1.2rem; }
h3 { font-size: 1rem; margin: 0 0 .5rem; }
article, .incomplete { border: 1px solid #ccc; border-left: .5rem solid #666;
  border-radius: .25rem; padding: .75rem 1rem; margin: 0 0 1rem; }
article p { margin: .25rem 0; }
.high { border-left-color: #b00020; }
.medium { border-left-color: #c25e00; }
.low { border-left-color: #1565c0; }
.incomplete { border: 3px solid #b00020; }
.meta { color: #555; font-size: .875rem; }
@media print {
  body { max-width: none; padding: 0; font-size: 11pt; }
  article, .incomplete { break-inside: avoid; }
  h1, h2, h3 { break-after: avoid; }
}
"""


def render(audit: Audit, now: datetime | None = None) -> str:
    title = f"SiteSentry report for {_text(audit.target)}"
    counts = ", ".join(
        f"{sum(f.severity == level for f in audit.findings)} {level.label}"
        for level in sorted(Severity, reverse=True)
    )
    if audit.accepted:
        counts += f", {len(audit.accepted)} accepted"
    lines = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{title}</title>",
        f"<style>{STYLE}</style>",
        "</head>",
        "<body>",
        f"<h1>{title}</h1>",
        f'<p class="meta">Generated {now or datetime.now(UTC):%Y-%m-%d %H:%M} UTC</p>',
        f"<p>Summary: {counts}</p>",
    ]
    # Ahead of the findings, so a partial report isn't mistaken for a full one.
    if audit.errors:
        lines += [
            '<section class="incomplete">',
            "<h2>Incomplete audit</h2>",
            "<p>These checks could not finish, so this report can't count them as passed.</p>",
            "<ul>",
            *(f"<li>{_text(error)}</li>" for error in audit.errors),
            "</ul>",
            "</section>",
        ]
    if audit.notes:
        lines += [
            "<h2>Not checked</h2>",
            "<ul>",
            *(f"<li>{_text(note)}</li>" for note in audit.notes),
            "</ul>",
        ]
    lines.append("<h2>Findings</h2>")
    if audit.findings:
        lines += [_finding(f) for f in audit.sorted_findings()]
    elif audit.errors:
        found = "nothing else" if audit.accepted else "nothing"
        lines.append(f"<p>The checks that finished found {found}.</p>")
    elif audit.accepted:
        lines.append("<p>No findings other than the accepted risks.</p>")
    else:
        lines.append("<p>No findings.</p>")
    if audit.accepted:
        lines.append("<h2>Accepted risks</h2>")
        lines += [_finding(f, risk) for f, risk in audit.sorted_accepted()]
    lines += ["</body>", "</html>"]
    # Character references for anything outside ASCII, so the file reads the same
    # whatever encoding the terminal or a redirect writes it in.
    return "\n".join(lines).encode("ascii", "xmlcharrefreplace").decode("ascii")


def _finding(finding: Finding, risk: AcceptedRisk | None = None) -> str:
    if risk is None:
        severity_class = finding.severity.label
        last = f"<p><strong>Fix:</strong> {_text(finding.fix)}</p>"
    else:
        # No severity color, so it doesn't look like something still to do.
        severity_class = "accepted"
        until = f" until {risk.expires}" if risk.expires else ""
        last = f"<p><strong>Accepted{until}:</strong> {_text(risk.reason)}</p>"
    return "\n".join(
        [
            f'<article class="{severity_class}">',
            f"<h3>{finding.severity.label.upper()}: {_text(finding.title)}</h3>",
            f"<p>{_text(finding.detail)}</p>",
            last,
            f'<p class="meta">Rule {_text(finding.rule_id)}</p>',
            "</article>",
        ]
    )


def _text(value: str) -> str:
    """Make text that may come from the audited site safe to put in the page."""
    return escape("".join(c for c in value if c.isprintable()))
