from datetime import UTC, datetime, timedelta

import pytest

from sitesentry.checks import cookies, email_dns, headers, tls
from sitesentry.models import Response, Severity, TlsInfo

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def response(*pairs, url="https://example.com/"):
    return Response(url=url, status=200, headers=pairs)


def ids(findings):
    return {f.rule_id for f in findings}


def test_bare_response_reports_missing_headers():
    assert ids(headers.check(response())) == {
        "HDR-HSTS-MISSING",
        "HDR-CSP-MISSING",
        "HDR-FRAMING",
        "HDR-NOSNIFF",
    }


def test_hardened_response_is_clean():
    hardened = response(
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("server", "nginx"),
    )
    assert headers.check(hardened) == []


@pytest.mark.parametrize("value", ["max-age=0", "max-age=300", "includeSubDomains"])
def test_short_hsts(value):
    assert ids(headers.check_hsts(response(("strict-transport-security", value)))) == {
        "HDR-HSTS-SHORT"
    }


def test_hsts_not_expected_over_http():
    assert headers.check_hsts(response(url="http://example.com/")) == []


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("script-src 'self'", set()),
        ("script-src 'self' 'unsafe-inline'", {"HDR-CSP-INLINE"}),
        ("script-src 'unsafe-inline' 'nonce-abc'", set()),
        ("script-src https:", {"HDR-CSP-WILDCARD"}),
        ("script-src 'strict-dynamic' 'nonce-abc' https:", set()),
        ("default-src *", {"HDR-CSP-WILDCARD"}),
        ("img-src 'self'", {"HDR-CSP-INLINE", "HDR-CSP-WILDCARD"}),
        ("script-src 'self'; script-src *", set()),
        ("script-src *, script-src 'self'", set()),
    ],
)
def test_csp(policy, expected):
    assert ids(headers.check_csp(response(("content-security-policy", policy)))) == expected


def test_x_frame_options_is_enough():
    assert headers.check_framing(response(("x-frame-options", "sameorigin"))) == []


def test_server_version():
    assert "HDR-SERVER-VERSION" in ids(headers.check_misc(response(("server", "nginx/1.18.0"))))


def test_session_cookie_without_attributes():
    findings = cookies.check(response(("set-cookie", "sessionid=topsecret; Path=/")))
    assert ids(findings) == {"COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE"}
    assert "topsecret" not in repr(findings)


def test_csrf_cookie_may_be_readable():
    raw = "XSRF-TOKEN=abc; Secure; SameSite=Lax"
    assert cookies.check(response(("set-cookie", raw))) == []


def test_each_set_cookie_header_is_checked():
    good = "sid=1; Secure; HttpOnly; SameSite=Lax"
    bad = "theme=dark; SameSite=Lax"
    findings = cookies.check(response(("set-cookie", good), ("set-cookie", bad)))
    assert [f.title for f in findings] == ["Cookie 'theme' is missing Secure"]


def cookie_findings(raw, rule_id):
    return [f for f in cookies.check(response(("set-cookie", raw))) if f.rule_id == rule_id]


@pytest.mark.parametrize(
    ("raw", "fix"),
    [
        ("__Secure-id=1", "add Secure"),
        ("__secure-id=1; Path=/", "add Secure"),
        ("__Host-id=1; Path=/", "add Secure"),
        ("__Host-id=1; Secure", "set Path=/"),
        ("__Host-id=1; Secure; Path=/app", "set Path=/"),
        ("__Host-id=1; Secure; Path=/; Path=", "set Path=/"),
        ("__Host-id=1; Secure; Path=/; Domain=example.com", "remove Domain"),
        ("__HOST-id=1; Domain=example.com", "add Secure, set Path=/, remove Domain"),
    ],
)
def test_broken_cookie_prefix(raw, fix):
    (finding,) = cookie_findings(raw, "COOKIE-PREFIX")
    assert finding.severity == Severity.MEDIUM
    assert finding.fix == f"To keep the prefix, {fix}."


@pytest.mark.parametrize(
    "raw",
    [
        "__Host-id=1; Secure; Path=/",
        "__Host-id=1; secure; path=/; Domain=",
        "__Secure-id=1; Secure; Domain=example.com; Path=/app",
        "my__Host-id=1",
        "__Host=1",
        "a=__Host-value",
        "nameless-value",
    ],
)
def test_cookie_prefix_not_broken(raw):
    assert cookie_findings(raw, "COOKIE-PREFIX") == []


@pytest.mark.parametrize(
    "raw",
    [
        "__Host-s3cret",
        "=__host-s3cret; Secure; Path=/",
        "__Secure-s3cret; Secure",
        "= __Secure-s3cret",
    ],
)
def test_nameless_cookie_posing_as_prefixed(raw):
    (finding,) = cookie_findings(raw, "COOKIE-PREFIX")
    assert finding.fix.startswith("Give the cookie a name")
    assert "s3cret" not in repr(finding)


@pytest.mark.parametrize(
    "raw",
    ["a=1; SameSite=None", "a=1; samesite=NONE", "a=1; SameSite=Lax; SameSite=None"],
)
def test_samesite_none_without_secure(raw):
    (finding,) = cookie_findings(raw, "COOKIE-SAMESITE-NONE")
    assert finding.severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "raw",
    ["a=1; SameSite=None; Secure", "a=1; SameSite=Lax", "a=1; SameSite=None; SameSite=Lax", "a=1"],
)
def test_samesite_none_not_reported(raw):
    assert cookie_findings(raw, "COOKIE-SAMESITE-NONE") == []


@pytest.mark.parametrize(
    ("days", "severity"), [(90, None), (14, None), (10, Severity.MEDIUM), (1, Severity.HIGH)]
)
def test_certificate_expiry(days, severity):
    findings = tls.check(TlsInfo(expires=NOW + timedelta(days=days)), now=NOW)
    assert [f.severity for f in findings] == ([severity] if severity is not None else [])


def test_untrusted_certificate():
    assert ids(tls.check(TlsInfo(error="self-signed certificate"))) == {"TLS-INVALID"}


def test_redirect():
    assert tls.check_redirect(response()) == []
    assert ids(tls.check_redirect(response(url="http://example.com/"))) == {"TLS-NO-REDIRECT"}


@pytest.mark.parametrize(
    ("spf", "dmarc", "expected"),
    [
        (["v=spf1 -all"], ["v=DMARC1; p=reject"], set()),
        ([], [], {"DNS-SPF-MISSING", "DNS-DMARC-MISSING"}),
        (["v=spf1 +all"], ["v=DMARC1; p=none"], {"DNS-SPF-PASS-ALL", "DNS-DMARC-NONE"}),
        (["v=spf1 ~all", "v=spf1 -all"], ["v=DMARC1;p=quarantine"], {"DNS-SPF-MULTIPLE"}),
        (["google-site-verification=x", "v=spf1 ~all"], ["v=DMARC1; p=reject"], set()),
    ],
)
def test_email_dns(spf, dmarc, expected):
    zone = {"example.com": spf, "_dmarc.example.com": dmarc}
    assert ids(email_dns.check("example.com", zone.__getitem__, [])) == expected
