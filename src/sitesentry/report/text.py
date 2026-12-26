"""Plain text report for the terminal."""

from sitesentry.models import Audit, Severity


def render(audit: Audit) -> str:
    lines = [f"SiteSentry report for {audit.target}", ""]
    for finding in audit.sorted_findings():
        lines += [
            f"[{finding.severity.label.upper()}] {finding.title} ({finding.rule_id})",
            f"  {finding.detail}",
            f"  Fix: {finding.fix}",
            "",
        ]
    if audit.errors:
        lines += ["Checks that could not finish:", *(f"  {e}" for e in audit.errors), ""]
    if audit.notes:
        lines += ["Not checked:", *(f"  {n}" for n in audit.notes), ""]
    counts = [
        f"{sum(f.severity == level for f in audit.findings)} {level.label}"
        for level in sorted(Severity, reverse=True)
    ]
    lines.append("Summary: " + ", ".join(counts))
    # Header values come from the audited site. Drop control characters so a
    # hostile one can't send escape codes to the terminal.
    return "\n".join("".join(c for c in line if c.isprintable()) for line in lines)
