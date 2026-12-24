"""Cookie attribute checks. Reports cookie names, never their values."""

import re

from sitesentry.models import Finding, Response, Severity

SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt", re.IGNORECASE)
# These have to be readable by scripts to work.
CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)


def check(response: Response) -> list[Finding]:
    findings = []
    for raw in response.get_all("set-cookie"):
        pair, *rest = raw.split(";")
        name, separator, _ = pair.partition("=")
        # Without "=" the whole pair is the value of a cookie with no name
        # (RFC 6265bis, section 5.6), so it must not be reported as the name.
        name = name.strip() if separator else ""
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
    return findings
