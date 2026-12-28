"""Cookie attribute checks. Reports cookie names, never their values."""

import re

from sitesentry.models import Finding, Response, Severity

SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt", re.IGNORECASE)
# These have to be readable by scripts to work.
CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)
# Browsers match name prefixes without regard to case (RFC 6265bis).
PREFIXES = ("__Host-", "__Secure-")


def check(response: Response) -> list[Finding]:
    findings = []
    for raw in response.get_all("set-cookie"):
        pair, *rest = raw.split(";")
        name, separator, value = pair.partition("=")
        # Without "=" the whole pair is the value of a cookie with no name
        # (RFC 6265bis, section 5.6), so it must not be reported as the name.
        name, value = (name.strip(), value.strip()) if separator else ("", name.strip())
        attributes = {
            key.strip().lower(): value.strip().lower()
            for key, _, value in (part.partition("=") for part in rest)
        }
        looks_like_session = bool(SESSION_NAME.search(name)) and not CSRF_NAME.search(name)
        if "secure" not in attributes:
            findings.append(
                Finding(
                    "COOKIE-SECURE",
                    Severity.MEDIUM if looks_like_session else Severity.LOW,
                    f"Cookie {name!r} is missing Secure",
                    "The browser may send it over unencrypted HTTP.",
                    "Add the Secure attribute.",
                )
            )
        if looks_like_session and "httponly" not in attributes:
            findings.append(
                Finding(
                    "COOKIE-HTTPONLY",
                    Severity.MEDIUM,
                    f"Cookie {name!r} is missing HttpOnly",
                    "It looks like a session cookie, and an XSS bug could read it.",
                    "Add the HttpOnly attribute.",
                )
            )
        if "samesite" not in attributes:
            findings.append(
                Finding(
                    "COOKIE-SAMESITE",
                    Severity.LOW,
                    f"Cookie {name!r} does not set SameSite",
                    "Browsers differ in what they do by default, so CSRF protection varies.",
                    "Set SameSite=Lax, or Strict if cross-site links don't need it.",
                )
            )
        if attributes.get("samesite") == "none" and "secure" not in attributes:
            findings.append(
                Finding(
                    "COOKIE-SAMESITE-NONE",
                    Severity.MEDIUM,
                    f"Cookie {name!r} sets SameSite=None without Secure",
                    "Browsers that enforce this reject the cookie, so it is never stored.",
                    "Add the Secure attribute, or use SameSite=Lax if cross-site requests "
                    "don't need the cookie.",
                )
            )
        findings.extend(_check_prefix(name, attributes) if name else _check_nameless(value))
    return findings


def _prefix_of(text: str) -> str | None:
    return next((p for p in PREFIXES if text.lower().startswith(p.lower())), None)


def _check_nameless(value: str) -> list[Finding]:
    """A cookie with no name is sent as its bare value, so it could pose as a prefixed one.

    Browsers reject it whatever its attributes are. Only the prefix is reported,
    because the rest is a cookie value.
    """
    prefix = _prefix_of(value)
    if prefix is None:
        return []
    return [
        Finding(
            "COOKIE-PREFIX",
            Severity.MEDIUM,
            f"A cookie with no name has a value starting with {prefix}",
            "Browsers that enforce name prefixes reject the cookie, so it is never stored.",
            "Give the cookie a name, with = between the name and the value.",
        )
    ]


def _check_prefix(name: str, attributes: dict[str, str]) -> list[Finding]:
    """A name prefix is a promise about the attributes, which browsers enforce."""
    prefix = _prefix_of(name)
    if prefix is None:
        return []
    problems = []
    if "secure" not in attributes:
        problems.append("add Secure")
    if prefix == "__Host-":
        if attributes.get("path") != "/":
            problems.append("set Path=/")
        # An empty Domain is ignored by browsers, the same as leaving it out.
        if attributes.get("domain"):
            problems.append("remove Domain")
    if not problems:
        return []
    return [
        Finding(
            "COOKIE-PREFIX",
            Severity.MEDIUM,
            f"Cookie {name!r} breaks the rules for the {prefix} prefix",
            "Browsers that enforce name prefixes reject the cookie, so it is never stored.",
            f"To keep the prefix, {', '.join(problems)}.",
        )
    ]
