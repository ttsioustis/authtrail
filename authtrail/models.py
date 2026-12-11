"""Core data types. Everything the tool reports carries an `Evidence` reference."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("critical", "high", "medium", "low", "info")


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Evidence:
    path: str  # relative to the analysed root, POSIX style
    line: int  # 1-based
    text: str

    @property
    def ref(self) -> str:
        return f"{self.path}:{self.line}"

    def to_dict(self) -> dict:
        return {"ref": self.ref, "text": self.text}


@dataclass
class Event:
    """A single parsed fact, e.g. 'password login for deploy from 203.0.113.77'."""

    time: datetime | None
    kind: str
    summary: str
    evidence: Evidence
    user: str | None = None
    ip: str | None = None
    data: dict = field(default_factory=dict)
    flagged: bool = False  # set by correlation when tied to suspicious activity

    def to_dict(self) -> dict:
        return {
            "time": self.time.isoformat() if self.time else None,
            "kind": self.kind,
            "summary": self.summary,
            "user": self.user,
            "ip": self.ip,
            "flagged": self.flagged,
            "data": self.data,
            "evidence": self.evidence.to_dict(),
        }


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    evidence: list[Evidence]
    time: datetime | None = None

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "time": self.time.isoformat() if self.time else None,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class TimelineEntry:
    time: datetime | None
    summary: str
    evidence: list[Evidence]
    flagged: bool

    def to_dict(self) -> dict:
        return {
            "time": self.time.isoformat() if self.time else None,
            "summary": self.summary,
            "flagged": self.flagged,
            "evidence": [e.ref for e in self.evidence],
        }
