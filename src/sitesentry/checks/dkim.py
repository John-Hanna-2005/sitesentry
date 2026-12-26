"""DKIM key record checks, for selectors the user names (RFC 6376)."""

import base64
import binascii
import re

from sitesentry.checks.spf import TxtLookup
from sitesentry.models import Finding, Severity

# RFC 8301: verifiers reject RSA keys under 1024 bits, and signers should use 2048.
MINIMUM_BITS = 1024
RECOMMENDED_BITS = 2048
ED25519_BYTES = 32  # RFC 8463.

RSA_OID = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1
INTEGER, BIT_STRING, OID, SEQUENCE = 0x02, 0x03, 0x06, 0x30

# Without re.ASCII, ignoring case also matches letters such as the long s and the Kelvin sign.
SELECTOR = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*", re.IGNORECASE | re.ASCII)


def check(selector: str, domain: str, lookup: TxtLookup, errors: list[str]) -> list[Finding]:
    """Check one selector's key record. A key type that can't be read goes in `errors`."""
    name = f"{selector}._domainkey.{domain}"
    # Other TXT records, such as one from a wildcard, aren't key records.
    records = [r for r in lookup(name) if _is_key_record(r)]
    if not records:
        return [
            Finding(
                "DNS-DKIM-MISSING",
                Severity.MEDIUM,
                f"No DKIM record for selector '{selector}'",
                f"There is no key record at {name}, so receivers can't verify signatures "
                "that use this selector.",
                "Check the selector name, then publish the key your mail provider gives you.",
            )
        ]
    if len(records) > 1:
        return [_invalid(selector, f"There is more than one key record at {name}.")]

    tags: dict[str, str] = {}
    for index, part in enumerate(records[0].split(";")):
        if not part.strip():
            continue
        key, separator, value = part.partition("=")
        key = key.strip()
        if not separator or key in tags:
            return [_invalid(selector, f"The tags in the record at {name} are malformed.")]
        if key == "v" and (index != 0 or value.strip() != "DKIM1"):
            return [_invalid(selector, f"The record at {name} doesn't start with v=DKIM1.")]
        tags[key] = value.strip()
    if "p" not in tags:
        return [_invalid(selector, f"The record at {name} has no p= tag.")]

    encoded = "".join(tags["p"].split())
    if not encoded:
        return [
            Finding(
                "DNS-DKIM-REVOKED",
                Severity.MEDIUM,
                f"DKIM key for selector '{selector}' is revoked",
                f"The record at {name} has an empty p= tag, so signatures that use this "
                "selector fail.",
                "If you still sign with this selector, switch to a new key and selector. "
                "If you retired it, check the selector you sign with now.",
            )
        ]

    key_type = tags.get("k", "rsa")
    if key_type not in {"rsa", "ed25519"}:
        errors.append(f"DKIM {selector}: cannot check key type '{key_type}'")
        return []
    try:
        data = base64.b64decode(encoded, validate=True)
        if key_type == "ed25519":
            if len(data) != ED25519_BYTES:
                raise ValueError("wrong length for an Ed25519 key")
            return []
        bits = rsa_bits(data)
    except (binascii.Error, ValueError):
        return [_invalid(selector, f"The p= tag at {name} isn't a readable {key_type} key.")]

    if bits >= RECOMMENDED_BITS:
        return []
    rejected = bits < MINIMUM_BITS
    return [
        Finding(
            "DNS-DKIM-WEAK-KEY",
            Severity.MEDIUM if rejected else Severity.LOW,
            f"DKIM key for selector '{selector}' is only {bits} bits",
            "Receivers treat signatures from RSA keys under 1024 bits as invalid."
            if rejected
            else "RSA keys under 2048 bits are easier to break than current guidance allows.",
            "Publish a key of at least 2048 bits under a new selector, then sign with it.",
        )
    ]


def rsa_bits(der: bytes) -> int:
    """Return the modulus size of a DER RSA public key. Raises ValueError if it isn't one.

    Records normally hold a SubjectPublicKeyInfo. RFC 6376 also describes the bare
    RSAPublicKey inside it, so both are accepted.
    """
    body = _only(der, SEQUENCE)
    if body[:1] == bytes([SEQUENCE]):
        algorithm, rest = _read(body, SEQUENCE)
        if _read(algorithm, OID)[0] != RSA_OID:
            raise ValueError("not an RSA key")
        bit_string = _only(rest, BIT_STRING)
        if bit_string[:1] != b"\x00":
            raise ValueError("unexpected padding in the key")
        body = _only(bit_string[1:], SEQUENCE)
    modulus, rest = _read(body, INTEGER)
    _only(rest, INTEGER)  # The exponent.
    # A set top bit would make the integer negative.
    if not modulus or modulus[0] & 0x80:
        raise ValueError("invalid modulus")
    return int.from_bytes(modulus, "big").bit_length()


def _read(data: bytes, tag: int) -> tuple[bytes, bytes]:
    """Split one DER value with the given tag into its content and what follows it."""
    if len(data) < 2 or data[0] != tag:
        raise ValueError("unexpected DER structure")
    length, start = data[1], 2
    if length & 0x80:
        count = length & 0x7F
        start += count
        if not 1 <= count <= 4 or len(data) < start:
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[2:start], "big")
    end = start + length
    if len(data) < end:
        raise ValueError("truncated DER value")
    return data[start:end], data[end:]


def _only(data: bytes, tag: int) -> bytes:
    content, rest = _read(data, tag)
    if rest:
        raise ValueError("data after the DER value")
    return content


def _is_key_record(record: str) -> bool:
    tags = [part.partition("=") for part in record.split(";")]
    return any(
        separator and (key.strip() == "p" or (key.strip(), value.strip()) == ("v", "DKIM1"))
        for key, separator, value in tags
    )


def _invalid(selector: str, detail: str) -> Finding:
    return Finding(
        "DNS-DKIM-INVALID",
        Severity.MEDIUM,
        f"DKIM record for selector '{selector}' is invalid",
        f"{detail} Receivers may be unable to verify signatures that use this selector.",
        "Publish the record again exactly as your mail provider gives it.",
    )
