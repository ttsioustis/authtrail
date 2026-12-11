"""Timestamp parsing for syslog lines.

Supports both formats found on real systems:
  BSD (traditional):  "Dec  8 02:14:52 web01 sshd[2290]: ..."      (no year)
  ISO (rsyslog/journal on newer distros): "2026-12-08T02:14:52.123456+01:00 web01 sshd[2290]: ..."

Times are reported as the host's local wall-clock time; timezone offsets are dropped so
both formats can be merged into one timeline.
"""

from __future__ import annotations

import re
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(\S+)\s+(.*)$")
_BSD = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$")
_PROGRAM = re.compile(r"^([\w\-./()]+?)(?:\[(\d+)\])?:\s?(.*)$")


class YearTracker:
    """Assigns years to BSD timestamps, rolling over when months wrap (Dec -> Jan)."""

    def __init__(self, base_year: int) -> None:
        self.year = base_year
        self.last_month: int | None = None

    def assign(self, month: int) -> int:
        if self.last_month is not None and month < self.last_month and self.last_month - month > 6:
            self.year += 1
        self.last_month = month
        return self.year


def parse_syslog_line(line: str, years: YearTracker) -> tuple[datetime, str, str, str | None, str] | None:
    """Return (time, host, program, pid, message) or None if the line is not syslog-formatted."""
    match = _ISO.match(line)
    if match:
        time = datetime.fromisoformat(match.group(1))
        host, rest = match.group(2), match.group(3)
    else:
        match = _BSD.match(line)
        if not match or match.group(1) not in MONTHS:
            return None
        month = MONTHS[match.group(1)]
        time = datetime(years.assign(month), month, int(match.group(2)),
                        int(match.group(3)), int(match.group(4)), int(match.group(5)))
        host, rest = match.group(6), match.group(7)
    prog = _PROGRAM.match(rest)
    if not prog:
        return time, host, "", None, rest
    return time, host, prog.group(1), prog.group(2), prog.group(3)


def default_base_year(first_month: int | None, now: datetime | None = None) -> int:
    """Best guess for the year of the first BSD timestamp in a log.

    A log cannot be from the future, so if its first month is later than the current
    month it must start in the previous year. Override with --year when you know better.
    """
    now = now or datetime.now()
    if first_month is not None and first_month > now.month:
        return now.year - 1
    return now.year
