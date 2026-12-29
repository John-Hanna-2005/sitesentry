import base64
import json

import pytest

from sitesentry import audit, cli, fetch
from sitesentry.checks import dkim
from sitesentry.models import Response, TlsInfo

# Public halves of a throwaway key made with openssl, in both encodings.
SPKI_1024 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDO9Y9ny15pnlGD2gsWeyGC2fBiHMhwfEomnBSq1fXx"
    "FFounY50AEvqVjU+BSNg36AETj/cULu8khvXGQh+TZegyPTfdg71o6dJ11EGAsYfgrKLizAbXls7Upy6"
    "AV+zeP0Srjrw5TKTicNvEEC0Ca8FSDL9gTELiwciSZ3Jfq06nwIDAQAB"
)
PKCS1_1024 = (
    "MIGJAoGBAM71j2fLXmmeUYPaCxZ7IYLZ8GIcyHB8SiacFKrV9fEUWi6djnQAS+pWNT4FI2DfoAROP9xQ"
    "u7ySG9cZCH5Nl6DI9N92DvWjp0nXUQYCxh+CsouLMBteWztSnLoBX7N4/RKuOvDlMpOJw28QQLQJrwVI"
    "Mv2BMQuLByJJncl+rTqfAgMBAAE="
)

NAME = "sel._domainkey.example.com"


def der(tag, content):
    length = len(content)
    if length < 128:
        return bytes([tag, length]) + content
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def rsa_key(bits, oid=dkim.RSA_OID):
    """A DER SubjectPublicKeyInfo whose modulus has exactly `bits` bits."""
    modulus = ((1 << (bits - 1)) | 1).to_bytes(bits // 8 + 1, "big")
    if modulus[0] == 0 and not modulus[1] & 0x80:
        modulus = modulus[1:]  # DER integers have no needless leading zero.
    key = der(0x30, der(0x02, modulus) + der(0x02, b"\x01\x00\x01"))
    algorithm = der(0x30, der(0x06, oid) + der(0x05, b""))
    return der(0x30, algorithm + der(0x03, b"\x00" + key))


def b64(data):
    return base64.b64encode(data).decode()


def run(*records):
    errors = []
    zone = {NAME: list(records)}
    return dkim.check("sel", "example.com", zone.__getitem__, errors), errors


def ids(findings):
    return [(f.rule_id, f.severity.label) for f in findings]


@pytest.mark.parametrize("key", [SPKI_1024, PKCS1_1024])
def test_reads_real_keys(key):
    assert dkim.rsa_bits(base64.b64decode(key)) == 1024
    findings, errors = run(f"v=DKIM1; k=rsa; p={key}")
    assert ids(findings) == [("DNS-DKIM-WEAK-KEY", "low")]
    assert "1024 bits" in findings[0].title
    assert errors == []


@pytest.mark.parametrize(
    ("bits", "expected"),
    [
        (512, [("DNS-DKIM-WEAK-KEY", "medium")]),
        (1023, [("DNS-DKIM-WEAK-KEY", "medium")]),
        (1024, [("DNS-DKIM-WEAK-KEY", "low")]),
        (2047, [("DNS-DKIM-WEAK-KEY", "low")]),
        (2048, []),
        (4096, []),
    ],
)
def test_rsa_key_size(bits, expected):
    # v= and k= are optional.
    assert ids(run(f"p={b64(rsa_key(bits))}")[0]) == expected


def test_folding_whitespace_in_the_key_is_ignored():
    key = b64(rsa_key(2048))
    assert run(f"v=DKIM1; p={key[:40]} \t{key[40:]};") == ([], [])


@pytest.mark.parametrize("records", [[], ["v=spf1 -all"], ["hello"]])
def test_missing_record(records):
    findings, errors = run(*records)
    assert ids(findings) == [("DNS-DKIM-MISSING", "medium")]
    assert NAME in findings[0].detail
    assert errors == []


@pytest.mark.parametrize("record", ["v=DKIM1; p=", "v=DKIM1; k=rsa; p= ;", "p="])
def test_revoked_key(record):
    assert ids(run(record)[0]) == [("DNS-DKIM-REVOKED", "medium")]


GOOD = b64(rsa_key(2048))


@pytest.mark.parametrize(
    "record",
    [
        "v=DKIM1; k=rsa",
        f"k=rsa; v=DKIM1; p={GOOD}",
        f"v=DKIM2; p={GOOD}; v=DKIM1",
        f"v=DKIM1; p={GOOD}; p=",
        f"v=DKIM1; junk; p={GOOD}",
        "v=DKIM1; p=not base64!",
        f"v=DKIM1; p={GOOD[:-8]}",
        f"v=DKIM1; p={b64(b'plain text')}",
        f"v=DKIM1; p={b64(rsa_key(2048) + b'x')}",
        f"v=DKIM1; p={b64(rsa_key(2048, oid=bytes.fromhex('2a8648ce3d0201')))}",
        f"v=DKIM1; p={b64(bytes([0x30, 0x84, 0xFF]))}",
        f"v=DKIM1; k=ed25519; p={b64(bytes(31))}",
    ],
)
def test_invalid_record(record):
    findings, errors = run(record)
    assert ids(findings) == [("DNS-DKIM-INVALID", "medium")]
    assert errors == []


def test_two_key_records_are_invalid():
    assert ids(run(f"p={GOOD}", "p=")[0]) == [("DNS-DKIM-INVALID", "medium")]


def test_ed25519_key():
    assert run(f"v=DKIM1; k=ed25519; p={b64(bytes(32))}") == ([], [])


def test_unknown_key_type_is_not_a_pass():
    findings, errors = run(f"v=DKIM1; k=new; p={GOOD}")
    assert findings == []
    assert errors == ["DKIM sel: cannot check key type 'new'"]


@pytest.fixture
def site(monkeypatch):
    """A healthy site. Returns its zone and the DNS names that were queried."""
    secure = Response(
        url="https://example.com/",
        status=200,
        headers=(
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", "default-src 'self'; frame-ancestors 'self'"),
            ("x-content-type-options", "nosniff"),
        ),
    )
    zone = {"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"]}
    queries = []

    def lookup(name):
        queries.append(name)
        value = zone.get(name, [])
        if isinstance(value, OSError):
            raise value
        return value

    monkeypatch.setattr(fetch, "fetch", lambda url, **_: secure)
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lookup)
    return zone, queries


@pytest.mark.parametrize("report_format", ["text", "json", "sarif", "html"])
def test_without_a_selector_the_report_says_so(site, capsys, report_format):
    assert cli.main(["example.com", "--format", report_format, "--fail-on", "info"]) == 0
    assert "--dkim-selector" in capsys.readouterr().out
    assert not any("_domainkey" in name for name in site[1])


def test_each_selector_is_checked_once(site, capsys):
    zone, queries = site
    zone["a._domainkey.mail.test"] = [f"p={GOOD}"]
    zone["mail.test"] = ["v=spf1 -all"]
    zone["_dmarc.mail.test"] = ["v=DMARC1; p=reject"]
    args = ["example.com", "--email-domain", "mail.test", "--format", "json"]
    for selector in ("a", "A", "b.c"):
        args += ["--dkim-selector", selector]
    assert cli.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in report["findings"]] == ["DNS-DKIM-MISSING"]
    assert "b.c._domainkey.mail.test" in report["findings"][0]["detail"]
    assert report["notes"] == []
    assert [q for q in queries if "_domainkey" in q] == [
        "a._domainkey.mail.test",
        "b.c._domainkey.mail.test",
    ]


def test_failed_lookup_is_incomplete_and_others_still_run(site):
    zone, _ = site
    zone["a._domainkey.example.com"] = OSError("timed out")
    result = audit.run("www.example.com", dkim_selectors=["a", "b"])
    assert result.errors == ["DKIM a: timed out"]
    assert [f.rule_id for f in result.findings] == ["DNS-DKIM-MISSING"]


def test_dkim_is_checked_when_other_email_lookups_fail(site):
    zone, _ = site
    zone["example.com"] = OSError("timed out")
    result = audit.run("example.com", dkim_selectors=["a"])
    assert result.errors == ["Email DNS: timed out"]
    assert [f.rule_id for f in result.findings] == ["DNS-DKIM-MISSING"]


@pytest.mark.parametrize(
    "selector", ["", "a b", "a..b", ".a", "a.", "x" * 64, "a/b", "\u017f1", "\u212a1"]
)
def test_bad_selector_is_a_usage_error(site, capsys, selector):
    with pytest.raises(SystemExit) as error:
        cli.main(["example.com", "--dkim-selector", selector])
    assert error.value.code == 2
    assert "not a DKIM selector" in capsys.readouterr().err
    assert site[1] == []
