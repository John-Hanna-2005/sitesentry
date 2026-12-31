"""Reads sitesentry.toml, the list of risks you've accepted.

Anything that isn't understood is an error. A mistake in this file must not
quietly hide a finding, or look as if it did.
"""

import tomllib
from datetime import date, datetime
from pathlib import Path

from sitesentry.models import AcceptedRisk
from sitesentry.rules import RULES

DEFAULT_PATH = Path("sitesentry.toml")
KEYS = {"rule", "reason", "expires"}
# Far more than an entry for every rule needs.
MAX_BYTES = 64 * 1024


def load(path: str | None = None) -> list[AcceptedRisk]:
    """Read `path`, or sitesentry.toml in the current directory if there is one."""
    file = DEFAULT_PATH if path is None else Path(path)
    try:
        # The path could be a link to something endless, such as /dev/zero.
        with file.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except FileNotFoundError as error:
        # Only the default file is optional. One that was asked for must exist.
        if path is None:
            return []
        raise ValueError(f"cannot read {file}: {error.strerror}") from error
    except OSError as error:
        raise ValueError(f"cannot read {file}: {error.strerror}") from error
    if len(data) > MAX_BYTES:
        raise ValueError(f"{file} is larger than {MAX_BYTES // 1024} KiB")
    try:
        return parse(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise ValueError(f"{file} is not UTF-8") from error
    except RecursionError as error:
        # tomllib recurses once per level of nested arrays and tables.
        raise ValueError(f"{file}: values are nested too deeply") from error
    except ValueError as error:
        raise ValueError(f"{file}: {error}") from error


def parse(text: str) -> list[AcceptedRisk]:
    data = tomllib.loads(text)
    if unknown := sorted(data.keys() - {"accept"}):
        raise ValueError(f"unknown setting: {', '.join(unknown)}")
    entries = data.get("accept", [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError("write each accepted risk under an [[accept]] heading")
    accepted: dict[str, AcceptedRisk] = {}
    for number, entry in enumerate(entries, start=1):
        risk = _risk(entry, f"[[accept]] entry {number}")
        if risk.rule_id in accepted:
            raise ValueError(f"{risk.rule_id} is listed more than once")
        accepted[risk.rule_id] = risk
    return list(accepted.values())


def _risk(entry: dict, where: str) -> AcceptedRisk:
    if unknown := sorted(entry.keys() - KEYS):
        raise ValueError(f"{where}: unknown key: {', '.join(unknown)}")
    rule = entry.get("rule")
    if not isinstance(rule, str) or rule not in RULES:
        raise ValueError(f"{where}: rule must be a rule ID SiteSentry reports, not {rule!r}")
    reason = entry.get("reason")
    # A line break would be dropped by the reports, running words together.
    if not isinstance(reason, str) or not reason.strip() or not reason.isprintable():
        raise ValueError(f"{where}: {rule} needs a reason, written on one line")
    expires = entry.get("expires")
    # A TOML date-time is also a date to Python, so rule it out by name.
    if expires is not None and (not isinstance(expires, date) or isinstance(expires, datetime)):
        raise ValueError(f"{where}: expires must be a date such as 2030-01-31, without quotes")
    return AcceptedRisk(rule, reason.strip(), expires)
