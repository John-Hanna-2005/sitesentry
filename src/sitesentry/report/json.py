"""JSON report for scripts."""

import json
from dataclasses import asdict

from sitesentry.models import Audit


def render(audit: Audit) -> str:
    return json.dumps(
        {
            "target": audit.target,
            "findings": [
                {**asdict(f), "severity": f.severity.label} for f in audit.sorted_findings()
            ],
            "accepted": [
                {
                    **asdict(finding),
                    "severity": finding.severity.label,
                    "reason": risk.reason,
                    "expires": risk.expires.isoformat() if risk.expires else None,
                }
                for finding, risk in audit.sorted_accepted()
            ],
            "errors": audit.errors,
            "notes": audit.notes,
        },
        indent=2,
    )
