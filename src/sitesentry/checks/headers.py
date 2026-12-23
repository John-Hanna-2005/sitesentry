"""Response header checks, including Content-Security-Policy."""

import re

from sitesentry.models import Finding, Response, Severity

SIX_MONTHS = 15_552_000


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse one policy. As browsers do, keep the first copy of a directive."""
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def check_hsts(response: Response) -> list[Finding]:
    if not response.url.startswith("https://"):
        return []
    fix = "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"
    values = response.get_all("strict-transport-security")
    if not values:
        return [
            Finding(
                "HDR-HSTS-MISSING",
                Severity.MEDIUM,
                "HSTS is not set",
                "A first visit over HTTP can be intercepted before the redirect to HTTPS.",
                fix,
            )
        ]
    # Browsers only honor the first HSTS header (RFC 6797, section 8.1).
    match = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)', values[0], re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < SIX_MONTHS:
        return [
            Finding(
                "HDR-HSTS-SHORT",
                Severity.LOW,
                "HSTS lifetime is short",
                f"max-age is {max_age} seconds, which is under six months.",
                fix,
            )
        ]
    return []


def check_csp(response: Response) -> list[Finding]:
    policies = [
        parse_csp(policy)
        for value in response.get_all("content-security-policy")
        for policy in value.split(",")
        if policy.strip()
    ]
    if not policies:
        return [
            Finding(
                "HDR-CSP-MISSING",
                Severity.MEDIUM,
                "No Content-Security-Policy",
                "Nothing limits which scripts run if an attacker injects markup.",
                "Start with Content-Security-Policy-Report-Only, then enforce a policy.",
            )
        ]
    # Several policies combine, so a script must pass all of them. A weakness
    # only counts when every policy has it.
    findings = []
    if all(_allows_inline(policy) for policy in policies):
        findings.append(
            Finding(
                "HDR-CSP-INLINE",
                Severity.MEDIUM,
                "CSP allows inline scripts",
                "Injected inline scripts would run, which defeats most of the XSS protection.",
                "Remove 'unsafe-inline' and use nonces or hashes for inline scripts.",
            )
        )
    if all(_allows_any_host(policy) for policy in policies):
        findings.append(
            Finding(
                "HDR-CSP-WILDCARD",
                Severity.MEDIUM,
                "CSP allows scripts from any host",
                "script-src accepts a wildcard or a whole scheme, or isn't restricted at all.",
                "List the script hosts you use, or switch to nonces with 'strict-dynamic'.",
            )
        )
    return findings


def _script_sources(policy: dict[str, list[str]]) -> list[str] | None:
    return policy.get("script-src", policy.get("default-src"))


def _allows_inline(policy: dict[str, list[str]]) -> bool:
    sources = _script_sources(policy)
    if sources is None:
        return True
    # Browsers ignore 'unsafe-inline' when a nonce, hash or 'strict-dynamic' is present.
    overridden = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'"
        for s in sources
    )
    return "'unsafe-inline'" in sources and not overridden


def _allows_any_host(policy: dict[str, list[str]]) -> bool:
    sources = _script_sources(policy)
    if sources is None:
        return True
    if "'strict-dynamic'" in sources:
        return False
    return any(s in {"*", "http:", "https:", "data:"} for s in sources)


def check_framing(response: Response) -> list[Finding]:
    for value in response.get_all("content-security-policy"):
        if any("frame-ancestors" in parse_csp(policy) for policy in value.split(",")):
            return []
    if (response.get("x-frame-options") or "").strip().upper() in {"DENY", "SAMEORIGIN"}:
        return []
    return [
        Finding(
            "HDR-FRAMING",
            Severity.MEDIUM,
            "Page can be framed by other sites",
            "Another site could overlay this page to trick users into clicking (clickjacking).",
            "Add frame-ancestors 'self' to the CSP, or send X-Frame-Options: SAMEORIGIN.",
        )
    ]


def check_misc(response: Response) -> list[Finding]:
    findings = []
    if (response.get("x-content-type-options") or "").strip().lower() != "nosniff":
        findings.append(
            Finding(
                "HDR-NOSNIFF",
                Severity.LOW,
                "MIME sniffing is not disabled",
                "Browsers may guess a file's type and treat an upload as a script.",
                "Send X-Content-Type-Options: nosniff",
            )
        )
    if "unsafe-url" in (response.get("referrer-policy") or "").lower():
        findings.append(
            Finding(
                "HDR-REFERRER",
                Severity.LOW,
                "Referrer-Policy leaks full URLs",
                "unsafe-url sends the path and query string to every site you link to.",
                "Send Referrer-Policy: strict-origin-when-cross-origin",
            )
        )
    server = response.get("server") or ""
    if re.search(r"/\d", server):
        findings.append(
            Finding(
                "HDR-SERVER-VERSION",
                Severity.INFO,
                "Server header shows a version",
                f"The server identifies itself as {server!r}.",
                "Turn off version tokens in the web server's config.",
            )
        )
    return findings


def check(response: Response) -> list[Finding]:
    return [
        *check_hsts(response),
        *check_csp(response),
        *check_framing(response),
        *check_misc(response),
    ]
