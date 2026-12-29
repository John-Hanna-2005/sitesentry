"""Scripts, styles, frames and images that an HTTPS page loads over plain HTTP.

The page is only parsed. Nothing it refers to is requested.
"""

import codecs
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from sitesentry.checks.headers import parse_csp
from sitesentry.models import Finding, Response, Severity

HTML_TYPES = {"text/html", "application/xhtml+xml"}
# A script with any other type is a block of data, so its src is never loaded.
SCRIPT_TYPES = {
    "",
    "module",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
    "application/x-ecmascript",
    "text/x-ecmascript",
    "text/x-javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
}
# Tags that look like markup inside these are only text.
# noscript is among them because browsers that run scripts skip its contents.
TEXT_ONLY = {"iframe", "noembed", "noframes", "noscript", "textarea", "title", "xmp"}
# The next address in a srcset, after any spaces and commas.
SRCSET_ADDRESS = re.compile(r"[ \t\r\n\f,]*([^ \t\r\n\f]+)")
EXAMPLES = 5
MAX_URL = 200
# Every relative address is joined to the base, so a huge one would take forever.
MAX_BASE = 2048


def check(response: Response, errors: list[str], notes: list[str]) -> list[Finding]:
    """Appends to `errors` if the page couldn't be checked in full."""
    if not response.url.startswith("https://"):
        notes.append("Mixed content wasn't checked: the HTTPS request ended at an http:// address.")
        return []
    if not 200 <= response.status < 300:
        errors.append(
            f"Mixed content: the request returned status {response.status}, "
            "so the home page may not have been checked"
        )
    media_type, charset = _content_type(response)
    if media_type and media_type not in HTML_TYPES:
        notes.append("Mixed content wasn't checked: the home page isn't HTML.")
        return []
    encoding = (response.get("content-encoding") or "identity").strip().lower()
    if encoding != "identity":
        errors.append("Mixed content: the page was sent compressed, so it wasn't read")
        return []
    if response.body_error:
        errors.append(f"Mixed content: {response.body_error}")

    parser = _Resources(response.url)
    try:
        # Not closed: that would treat a tag cut off at the end as text.
        parser.feed(_decode(response.body, charset))
    except (AssertionError, ValueError) as error:
        errors.append(f"Mixed content: the HTML could not be parsed: {error}")

    if parser.long_base:
        errors.append(
            "Mixed content: the <base href> is too long, so relative addresses weren't checked"
        )

    upgraded = any(
        "upgrade-insecure-requests" in parse_csp(policy)
        for value in response.get_all("content-security-policy")
        for policy in value.split(",")
    )
    findings = []
    if parser.active:
        findings.append(
            _finding(
                "CONTENT-MIXED-ACTIVE",
                Severity.MEDIUM,
                "Page loads scripts, styles or frames over HTTP",
                parser.active,
                "Browsers block these, so parts of the page may not work.",
                upgraded,
            )
        )
    if parser.passive:
        findings.append(
            _finding(
                "CONTENT-MIXED-PASSIVE",
                Severity.LOW,
                "Page loads images over HTTP",
                parser.passive,
                "Browsers upgrade or block these, and one that doesn't would let "
                "the network replace them.",
                upgraded,
            )
        )
    return findings


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    urls: dict[str, None],
    effect: str,
    upgraded: bool,
) -> Finding:
    if upgraded:
        severity = Severity.INFO
        effect = "The CSP's upgrade-insecure-requests makes browsers ask for them over HTTPS."
    shown = ", ".join(list(urls)[:EXAMPLES])
    if len(urls) > EXAMPLES:
        shown += f" and {len(urls) - EXAMPLES} more"
    return Finding(
        rule_id,
        severity,
        title,
        f"{effect} Found: {shown}",
        "Change these addresses to https://, or host the files on your own site.",
    )


def _content_type(response: Response) -> tuple[str, str | None]:
    media_type, *parameters = (response.get_all("content-type") or [""])[-1].split(";")
    charset = None
    for parameter in parameters:
        key, _, value = parameter.partition("=")
        if key.strip().lower() == "charset":
            charset = value.strip().strip("\"'")
    return media_type.strip().lower(), charset


def _decode(body: bytes, charset: str | None) -> str:
    # The site picks the charset, and some of Python's codecs are very slow or
    # hide markup. Apart from UTF-16, the ones web pages use keep ASCII as it
    # is, so reading them as UTF-8 finds the same tags.
    # A byte order mark wins over the header, as it does in browsers.
    if body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return body.decode("utf-16", "replace")
    if not body.startswith(codecs.BOM_UTF8):
        label = (charset or "").lower()
        if label in {"utf-16", "utf-16le", "utf-16be"}:
            # Browsers take plain "utf-16" as little-endian.
            return body.decode("utf-16-be" if label == "utf-16be" else "utf-16-le", "replace")
    return body.decode("utf-8-sig", "replace")


class _Resources(HTMLParser):
    """Collects the http:// addresses a browser would load for this page."""

    def __init__(self, page_url: str):
        super().__init__()
        # A relative address keeps the page's https, so the path doesn't matter here.
        self.page_url = page_url if len(page_url) <= MAX_BASE else "https://long.invalid/"
        self.base = self.page_url
        self.long_base = False
        self.base_seen = False
        # Dicts, to drop repeats and keep the page's order.
        self.active: dict[str, None] = {}
        self.passive: dict[str, None] = {}
        self.templates = 0
        self.pictures = 0
        self.text_only: str | None = None

    def handle_starttag(self, tag, attrs):
        if self.text_only:
            return
        attributes: dict[str, str] = {}
        for name, value in attrs:
            # As browsers do, keep the first copy of an attribute.
            attributes.setdefault(name, value or "")
        if tag in TEXT_ONLY:
            self.text_only = tag
        elif tag == "template":
            self.templates += 1
        # A template's contents aren't loaded.
        if self.templates:
            return
        src = attributes.get("src")
        if tag == "picture":
            self.pictures += 1
        elif tag == "base" and "href" in attributes and not self.base_seen:
            self.base_seen = True
            base = self._resolve(attributes["href"]) or self.page_url
            if len(base) > MAX_BASE:
                self.long_base = True
            else:
                self.base = base
        elif tag == "script" and attributes.get("type", "").strip().lower() in SCRIPT_TYPES:
            self._add(self.active, src)
        elif tag == "link" and "stylesheet" in attributes.get("rel", "").lower().split():
            self._add(self.active, attributes.get("href"))
        elif tag in {"iframe", "frame"} and not (tag == "iframe" and "srcdoc" in attributes):
            # srcdoc takes the place of src in an iframe.
            self._add(self.active, src)
        elif tag in {"img", "image"}:
            self._add(self.passive, src)
            self._add_srcset(attributes.get("srcset", ""))
        elif tag == "source" and self.pictures:
            self._add_srcset(attributes.get("srcset", ""))
        elif tag == "input" and attributes.get("type", "").lower() == "image":
            self._add(self.passive, src)
        elif tag == "video":
            self._add(self.passive, attributes.get("poster"))

    def handle_endtag(self, tag):
        if tag == self.text_only:
            self.text_only = None
        elif self.text_only:
            return
        elif tag == "template" and self.templates:
            self.templates -= 1
        elif tag == "picture" and self.pictures and not self.templates:
            self.pictures -= 1

    def _resolve(self, address: str) -> str | None:
        try:
            return urljoin(self.base, address.strip(" \t\r\n\f"))
        except ValueError:
            # Not a valid URL, so a browser wouldn't load it either.
            return None

    def _add(self, found: dict[str, None], address: str | None):
        if not address or not (url := self._resolve(address)):
            return
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.netloc:
            return
        # Credentials, queries and fragments can hold secrets, and reports get shared.
        host = parts.netloc.rpartition("@")[2]
        shown = urlunsplit(("http", host, parts.path, "", ""))
        found[shown if len(shown) <= MAX_URL else f"{shown[:MAX_URL]}..."] = None

    def _add_srcset(self, srcset: str):
        for address in _srcset_addresses(srcset):
            self._add(self.passive, address)


def _srcset_addresses(srcset: str) -> list[str]:
    """Split a srcset. A comma can be part of an address, so splitting on it isn't enough.

    Moves along the string instead of cutting it, which would take quadratic time.
    """
    addresses = []
    position = 0
    while match := SRCSET_ADDRESS.match(srcset, position):
        address = match[1]
        position = match.end()
        if address.endswith(","):
            address = address.rstrip(",")
        else:
            comma = srcset.find(",", position)
            position = len(srcset) if comma < 0 else comma + 1
        addresses.append(address)
    return addresses
