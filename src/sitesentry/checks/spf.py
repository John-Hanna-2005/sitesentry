"""SPF checks, following include and redirect as RFC 7208 describes."""

import re
from collections.abc import Callable

from sitesentry.models import Finding, Severity

TxtLookup = Callable[[str], list[str]]

# RFC 7208 section 4.6.4. These terms make a receiver query DNS.
LOOKUP_LIMIT = 10
QUERYING = {"a", "mx", "ptr", "exists", "include"}
DOMAIN = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")


class _LimitReached(Exception):
    pass


def check(domain: str, lookup: TxtLookup, errors: list[str]) -> list[Finding]:
    """Check a domain's SPF record. Targets that can't be followed go in `errors`."""
    records = _spf_records(lookup(domain))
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
    walk = _Walk(lookup, errors)
    try:
        passes_all = walk.record(records[0], (domain.lower().rstrip("."),))
    except _LimitReached:
        passes_all = walk.passes_all
        walk.findings.append(
            Finding(
                "DNS-SPF-LOOKUP-LIMIT",
                Severity.MEDIUM,
                "SPF needs more than 10 DNS lookups",
                "Counting include, redirect, a, mx, ptr and exists terms, including those in "
                "included records, goes past the limit in RFC 7208. Receivers that reach it "
                "treat SPF as a permanent error.",
                "Remove services you no longer send from, or replace a and mx with ip4 and ip6.",
            )
        )
    if passes_all:
        walk.findings.append(
            Finding(
                "DNS-SPF-PASS-ALL",
                Severity.HIGH,
                "SPF allows any sender",
                "The record, or one it includes or redirects to, has +all, so every server "
                "on the internet passes.",
                "End the record with ~all or -all.",
            )
        )
    # The same broken target can be named more than once.
    return list(dict.fromkeys(walk.findings))


def _spf_records(txt: list[str]) -> list[str]:
    return [r for r in txt if r.lower().split(" ")[0] == "v=spf1"]


class _Walk:
    """One pass over a record and everything it includes or redirects to."""

    def __init__(self, lookup: TxtLookup, errors: list[str]):
        self.lookup = lookup
        self.errors = errors
        self.findings: list[Finding] = []
        self.lookups = 0
        # Set as soon as it's known, so it survives stopping at the limit.
        self.passes_all = False

    def record(self, record: str, chain: tuple[str, ...], counts: bool = True) -> bool:
        """Walk one record. Returns whether it lets any sender pass.

        `chain` is the domains that led here. `counts` is false below an include
        that can't turn a match into a pass.
        """
        redirect = None
        passes = False
        for term in record.lower().split()[1:]:
            if term.startswith("redirect="):
                redirect = term.removeprefix("redirect=")
                continue
            qualifier = term[0] if term[0] in "+-~?" else "+"
            mechanism = term.lstrip("+-~?")
            name = re.split("[:/=]", mechanism, maxsplit=1)[0]
            if mechanism[len(name) :].startswith("="):
                continue  # Another modifier, such as exp.
            if name == "all":
                # Nothing after all is evaluated, and it overrides redirect.
                if qualifier == "+":
                    passes = True
                    self.passes_all |= counts
                return passes
            if name in QUERYING:
                self._count()
            if name == "include":
                target = mechanism.partition(":")[2]
                included = self.follow("include", target, chain, counts and qualifier == "+")
                passes |= included and qualifier == "+"
        if redirect is not None:
            self._count()
            passes |= self.follow("redirect", redirect, chain, counts)
        return passes

    def _count(self) -> None:
        self.lookups += 1
        if self.lookups > LOOKUP_LIMIT:
            raise _LimitReached

    def follow(self, kind: str, target: str, chain: tuple[str, ...], counts: bool) -> bool:
        if "%" in target:
            # Macros depend on the message being checked, so there's no one record.
            self.errors.append(f"SPF: cannot follow {kind} of {target}, which uses macros")
            return False
        domain = target.rstrip(".")
        if len(domain) > 253 or not DOMAIN.fullmatch(domain):
            self._broken(kind, target, "is not a valid domain name")
            return False
        if domain in chain:
            path = " -> ".join([*chain, domain])
            self.findings.append(
                Finding(
                    "DNS-SPF-LOOP",
                    Severity.MEDIUM,
                    f"SPF {kind} of {domain} loops",
                    f"The records refer back to each other ({path}), so SPF cannot be evaluated.",
                    f"Remove the {kind} that closes the loop.",
                )
            )
            return False
        try:
            records = _spf_records(self.lookup(domain))
        except OSError as error:
            self.errors.append(f"SPF: {error}")
            return False
        if len(records) != 1:
            problem = "has no SPF record" if not records else "has more than one SPF record"
            self._broken(kind, domain, problem)
            return False
        return self.record(records[0], (*chain, domain), counts)

    def _broken(self, kind: str, target: str, problem: str) -> None:
        self.findings.append(
            Finding(
                "DNS-SPF-BROKEN-REFERENCE",
                Severity.MEDIUM,
                f"SPF {kind} of '{target}' does not resolve",
                f"The target {problem}. Receivers that reach this term treat SPF as a "
                "permanent error.",
                f"Correct or remove the {kind}.",
            )
        )
