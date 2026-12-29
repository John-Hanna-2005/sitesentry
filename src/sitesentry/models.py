"""Data types shared by the fetcher, checks and reports."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    detail: str
    fix: str


@dataclass(frozen=True)
class Response:
    """The final response after redirects. Header names are lowercase."""

    url: str
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    # Empty unless the fetch asked for it. `body_error` is set if it's incomplete.
    body: bytes = b""
    body_error: str | None = None

    def get_all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key == name.lower()]

    def get(self, name: str) -> str | None:
        values = self.get_all(name)
        return ", ".join(values) if values else None


@dataclass(frozen=True)
class TlsInfo:
    """What a verified TLS handshake showed. `error` is set if it failed."""

    protocol: str | None = None
    expires: datetime | None = None
    error: str | None = None


@dataclass
class Audit:
    target: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # What was left out on purpose. It doesn't affect the exit code.
    notes: list[str] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.rule_id))
