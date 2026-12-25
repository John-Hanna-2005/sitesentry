"""SPF and DMARC checks. DKIM needs a selector, so it isn't covered yet."""

from sitesentry.checks import spf
from sitesentry.checks.spf import TxtLookup
from sitesentry.models import Finding, Severity


def check(domain: str, lookup: TxtLookup, errors: list[str]) -> list[Finding]:
    return [*spf.check(domain, lookup, errors), *check_dmarc(domain, lookup)]


def check_dmarc(domain: str, lookup: TxtLookup) -> list[Finding]:
    records = [
        r for r in lookup(f"_dmarc.{domain}") if r.replace(" ", "").lower().startswith("v=dmarc1")
    ]
    if len(records) != 1:
        return [
            Finding(
                "DNS-DMARC-MISSING",
                Severity.MEDIUM,
                "No usable DMARC record",
                f"Found {len(records)} records at _dmarc.{domain}. Receivers need exactly one.",
                'Start with "v=DMARC1; p=none; rua=mailto:..." and tighten it over time.',
            )
        ]
    tags = {
        key.strip().lower(): value.strip().lower()
        for key, _, value in (part.partition("=") for part in records[0].split(";"))
    }
    if tags.get("p") not in {"quarantine", "reject"}:
        return [
            Finding(
                "DNS-DMARC-NONE",
                Severity.LOW,
                "DMARC only monitors",
                "The policy doesn't ask receivers to act on spoofed email.",
                "Move to p=quarantine, then p=reject, once reports show real mail passing.",
            )
        ]
    return []
