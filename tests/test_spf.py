import pytest

from sitesentry import cli, fetch
from sitesentry.checks import spf
from sitesentry.models import Response, TlsInfo


def run(zone, failing=()):
    """Check example.com against a fake zone. Returns findings, errors and queries."""
    queries, errors = [], []

    def lookup(name):
        queries.append(name)
        if name in failing:
            raise OSError(f"DNS lookup failed for {name}: timed out")
        value = zone.get(name, [])
        return [value] if isinstance(value, str) else value

    return spf.check("example.com", lookup, errors), errors, queries


def ids(findings):
    return sorted(f.rule_id for f in findings)


def chain(length):
    """example.com includes d1, which includes d2, and so on."""
    names = ["example.com", *(f"d{n}.test" for n in range(1, length + 1))]
    zone = {a: f"v=spf1 include:{b} -all" for a, b in zip(names, names[1:], strict=False)}
    zone[names[-1]] = "v=spf1 -all"
    return zone


@pytest.mark.parametrize(("length", "expected"), [(10, []), (11, ["DNS-SPF-LOOKUP-LIMIT"])])
def test_limit_counts_nested_includes(length, expected):
    findings, errors, queries = run(chain(length))
    assert ids(findings) == expected
    assert errors == []
    assert len(queries) == 11  # The record itself and at most ten targets.


@pytest.mark.parametrize(
    ("terms", "over"),
    [
        ("a mx ptr exists:x.test a:x.test mx/24 -a ~mx ?a a//64", False),
        ("a mx ptr exists:x.test a:x.test mx/24 -a ~mx ?a a//64 +mx", True),
        ("ip4:192.0.2.1 ip6:2001:db8::1 exp=why.test " * 11, False),
    ],
)
def test_which_terms_count(terms, over):
    findings, _, _ = run({"example.com": f"v=spf1 {terms} -all"})
    assert ids(findings) == (["DNS-SPF-LOOKUP-LIMIT"] if over else [])


def test_terms_in_included_and_redirected_records_count():
    zone = {
        "example.com": "v=spf1 a a a a redirect=r.test",
        "r.test": "v=spf1 include:i.test a a -all",
        "i.test": "v=spf1 mx mx mx -all",
    }
    findings, _, _ = run(zone)
    assert ids(findings) == ["DNS-SPF-LOOKUP-LIMIT"]


def test_repeated_include_counts_each_time():
    zone = {"example.com": "v=spf1 " + "include:i.test " * 6 + "-all", "i.test": "v=spf1 a -all"}
    findings, _, _ = run(zone)
    assert ids(findings) == ["DNS-SPF-LOOKUP-LIMIT"]


@pytest.mark.parametrize(
    "zone",
    [
        {"example.com": "v=spf1 include:EXAMPLE.com. -all"},
        {"example.com": "v=spf1 redirect=a.test", "a.test": "v=spf1 include:example.com -all"},
        {
            "example.com": "v=spf1 include:a.test -all",
            "a.test": "v=spf1 include:b.test -all",
            "b.test": "v=spf1 redirect=a.test",
        },
    ],
)
def test_loops(zone):
    findings, errors, _ = run(zone)
    assert ids(findings) == ["DNS-SPF-LOOP"]
    assert errors == []


@pytest.mark.parametrize("kind", ["include:", "redirect="])
@pytest.mark.parametrize(
    ("target", "records"),
    [
        ("gone.test", []),
        ("two.test", ["v=spf1 -all", "v=spf1 ~all"]),
        ("bad..test", []),
        ("", []),
    ],
)
def test_broken_reference(kind, target, records):
    findings, errors, _ = run({"example.com": f"v=spf1 {kind}{target}", target: records})
    assert ids(findings) == ["DNS-SPF-BROKEN-REFERENCE"]
    assert errors == []


def test_each_broken_target_is_reported_once():
    record = "v=spf1 include:one.test include:one.test include:two.test -all"
    findings, _, _ = run({"example.com": record})
    assert [f.title for f in findings] == [
        "SPF include of 'one.test' does not resolve",
        "SPF include of 'two.test' does not resolve",
    ]


def test_all_stops_evaluation_and_overrides_redirect():
    record = "v=spf1 redirect=gone.test -all include:gone.test +all"
    findings, _, queries = run({"example.com": record})
    assert findings == []
    assert queries == ["example.com"]


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 redirect=open.test", ["DNS-SPF-PASS-ALL"]),
        ("v=spf1 include:open.test -all", ["DNS-SPF-PASS-ALL"]),
        ("v=spf1 -include:open.test -all", []),
        ("v=spf1 ~include:open.test -all", []),
    ],
)
def test_pass_all_through_another_record(record, expected):
    findings, _, _ = run({"example.com": record, "open.test": "v=spf1 +all"})
    assert ids(findings) == expected


def test_pass_all_found_before_the_limit_is_kept():
    record = "v=spf1 include:open.test" + " a" * 10
    findings, _, _ = run({"example.com": record, "open.test": "v=spf1 +all"})
    assert ids(findings) == ["DNS-SPF-LOOKUP-LIMIT", "DNS-SPF-PASS-ALL"]


def test_failed_lookup_is_an_error_and_the_walk_goes_on():
    record = "v=spf1 include:slow.test include:gone.test -all"
    findings, errors, _ = run({"example.com": record}, failing={"slow.test"})
    assert ids(findings) == ["DNS-SPF-BROKEN-REFERENCE"]
    assert errors == ["SPF: DNS lookup failed for slow.test: timed out"]


@pytest.mark.parametrize("kind", ["include:", "redirect="])
def test_macro_target_is_not_looked_up(kind):
    findings, errors, queries = run({"example.com": f"v=spf1 {kind}%{{i}}._spf.test"})
    assert findings == []
    assert len(errors) == 1 and "macros" in errors[0]
    assert queries == ["example.com"]


def test_unfollowed_include_makes_the_audit_incomplete(monkeypatch, capsys):
    zone = {
        "example.com": ["v=spf1 include:slow.test -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
    }

    def lookup(name):
        if name not in zone:
            raise OSError(f"DNS lookup failed for {name}: timed out")
        return zone[name]

    monkeypatch.setattr(fetch, "fetch", lambda url, **_: Response("https://example.com/", 200))
    monkeypatch.setattr(fetch, "inspect_tls", lambda host: TlsInfo())
    monkeypatch.setattr(fetch, "accepts_tls_version", lambda host, version: False)
    monkeypatch.setattr(fetch, "lookup_txt", lookup)
    assert cli.main(["example.com"]) == 2
    assert "SPF: DNS lookup failed for slow.test" in capsys.readouterr().out
