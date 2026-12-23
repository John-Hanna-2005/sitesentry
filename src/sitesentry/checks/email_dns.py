"""SPF and DMARC checks. DKIM needs a selector, so it isn't covered yet."""

from collections.abc import Callable

from sitesentry.models import Finding, Severity

TxtLookup = Callable[[str], list[str]]


def check(domain: str, lookup: TxtLookup) -> list[Finding]:
    return [*check_spf(domain, lookup), *check_dmarc(domain, lookup)]


def check_spf(domain: str, lookup: TxtLookup) -> list[Finding]:
    records = [r for r in lookup(domain) if r.lower().split(" ")[0] == "v=spf1"]
    if not records:
        return [
            Finding(
                "DNS-SPF-MISSING",
                Severity.MEDIUM,
                "No SPF record",
                f"{domain} doesn't say which servers may send its email.",
                'Publish a TXT record. If the domain sends no email, use "v=spf1 -all".',
            )
        ]
    if len(records) > 1:
        return [
            Finding(
                "DNS-SPF-MULTIPLE",
                Severity.MEDIUM,
                "More than one SPF record",
                "Receivers treat this as a permanent error, so SPF fails.",
                "Merge them into one record.",
            )
        ]
    terms = records[0].lower().split()
    if "+all" in terms or "all" in terms:
        return [
            Finding(
                "DNS-SPF-PASS-ALL",
                Severity.HIGH,
                "SPF allows any sender",
                "The record ends in +all, so every server on the internet passes.",
                "End the record with ~all or -all.",
            )
        ]
    return []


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
