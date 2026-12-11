"""Parse static system files: passwd, group, crontabs, shell histories, authorized_keys."""

from __future__ import annotations

from dataclasses import dataclass

from authtrail.collect import SourceFile
from authtrail.models import Evidence


@dataclass(frozen=True)
class Account:
    name: str
    uid: int
    gid: int
    home: str
    shell: str
    evidence: Evidence

    @property
    def can_login(self) -> bool:
        return not self.shell.endswith(("nologin", "false", "sync"))


@dataclass(frozen=True)
class GroupEntry:
    name: str
    gid: int
    members: tuple[str, ...]
    evidence: Evidence


@dataclass(frozen=True)
class CronEntry:
    schedule: str
    user: str
    command: str
    evidence: Evidence


@dataclass(frozen=True)
class HistoryLine:
    owner: str
    command: str
    evidence: Evidence


@dataclass(frozen=True)
class AuthorizedKey:
    owner: str
    key_type: str
    comment: str
    evidence: Evidence


def parse_passwd(src: SourceFile | None) -> list[Account]:
    accounts = []
    for number, line in enumerate(src.lines if src else (), start=1):
        parts = line.split(":")
        if len(parts) < 7 or line.startswith("#"):
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        accounts.append(Account(parts[0], uid, gid, parts[5], parts[6], Evidence(src.rel, number, line)))
    return accounts


def parse_group(src: SourceFile | None) -> list[GroupEntry]:
    groups = []
    for number, line in enumerate(src.lines if src else (), start=1):
        parts = line.split(":")
        if len(parts) < 4 or line.startswith("#"):
            continue
        members = tuple(m for m in parts[3].split(",") if m)
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        groups.append(GroupEntry(parts[0], gid, members, Evidence(src.rel, number, line)))
    return groups


def parse_crontab(src: SourceFile, has_user_field: bool) -> list[CronEntry]:
    """System crontabs have a user column; per-user crontabs are owned by the file name."""
    owner = src.rel.rsplit("/", 1)[-1]
    entries = []
    for number, raw in enumerate(src.lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        first = line.split(None, 1)[0]
        if "=" in first and not first.startswith(("@", "*")) and not first[0].isdigit():
            continue  # environment assignment such as SHELL=/bin/sh
        fields = line.split()
        n_sched = 1 if fields[0].startswith("@") else 5
        if len(fields) <= n_sched + (1 if has_user_field else 0):
            continue
        schedule = " ".join(fields[:n_sched])
        if has_user_field:
            user, command = fields[n_sched], " ".join(fields[n_sched + 1:])
        else:
            user, command = owner, " ".join(fields[n_sched:])
        entries.append(CronEntry(schedule, user, command, Evidence(src.rel, number, raw)))
    return entries


def parse_history(src: SourceFile, owner: str) -> list[HistoryLine]:
    lines = []
    for number, raw in enumerate(src.lines, start=1):
        command = raw.split(";", 1)[1] if raw.startswith(": ") and ";" in raw else raw  # zsh extended format
        if command.strip() and not command.startswith("#"):
            lines.append(HistoryLine(owner, command.strip(), Evidence(src.rel, number, raw)))
    return lines


def parse_authorized_keys(src: SourceFile, owner: str) -> list[AuthorizedKey]:
    keys = []
    for number, raw in enumerate(src.lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        type_index = next((i for i, p in enumerate(parts) if p.startswith(("ssh-", "ecdsa-", "sk-"))), None)
        if type_index is None:
            continue
        comment = " ".join(parts[type_index + 2:]) if len(parts) > type_index + 2 else ""
        keys.append(AuthorizedKey(owner, parts[type_index], comment, Evidence(src.rel, number, raw)))
    return keys
