"""Parse auth.log / secure into typed events (sshd, sudo, su, useradd, usermod, passwd)."""

from __future__ import annotations

import re
from datetime import datetime

from authtrail.collect import SourceFile
from authtrail.models import Event, Evidence
from authtrail.timeutil import MONTHS, YearTracker, default_base_year, parse_syslog_line

# (kind, program prefix, regex). Order matters: the first match wins.
_RULES: list[tuple[str, str, re.Pattern]] = [
    ("ssh_failed", "sshd", re.compile(r"Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)")),
    ("ssh_invalid_user", "sshd", re.compile(r"Invalid user (\S*) from (\S+)")),
    ("ssh_accepted", "sshd", re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")),
    ("ssh_disconnect", "sshd", re.compile(r"(?:Received disconnect|Disconnected) from (?:user (\S+) )?(\S+) port (\d+)")),
    ("session_open", "", re.compile(r"pam_unix\((\S+?):session\): session opened for user (\S+?)(?:\(uid=\d+\))?(?: by (\S+))?$")),
    ("session_close", "", re.compile(r"pam_unix\((\S+?):session\): session closed for user (\S+)")),
    ("sudo_failed", "sudo", re.compile(r"^\s*(\S+) : (\d+) incorrect password attempts? ;.*COMMAND=(.*)$")),
    ("sudo_command", "sudo", re.compile(r"^\s*(\S+) : (?:.*?; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; (?:.*?; )?COMMAND=(.*)$")),
    ("su_success", "su", re.compile(r"Successful su for (\S+) by (\S+)")),
    ("user_added", "useradd", re.compile(r"new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]+), shell=([^,\s]+)")),
    ("group_added", "", re.compile(r"new group: name=([^,]+), GID=(\d+)")),
    ("group_member_added", "usermod", re.compile(r"add '(\S+)' to (shadow )?group '(\S+)'")),
    ("user_deleted", "userdel", re.compile(r"delete user '(\S+)'")),
    ("password_changed", "", re.compile(r"password changed for (\S+)")),
]

NOISE_KINDS = {"session_open", "session_close", "ssh_failed", "ssh_invalid_user"}


def _event(kind: str, m: re.Match, time: datetime, ev: Evidence) -> Event:
    if kind == "ssh_failed":
        method, invalid, user, ip, port = m.groups()
        label = "invalid user " if invalid else ""
        return Event(time, kind, f"failed {method} login for {label}{user} from {ip}", ev, user, ip,
                     {"method": method, "invalid_user": bool(invalid), "port": int(port)})
    if kind == "ssh_invalid_user":
        user, ip = m.groups()
        return Event(time, kind, f"login attempt for non-existent user {user} from {ip}", ev, user, ip)
    if kind == "ssh_accepted":
        method, user, ip, port = m.groups()
        return Event(time, kind, f"SSH login as {user} from {ip} ({method})", ev, user, ip, {"method": method, "port": int(port)})
    if kind == "ssh_disconnect":
        user, ip, port = m.groups()
        return Event(time, kind, f"SSH connection from {ip} port {port} closed", ev, user, ip, {"port": int(port)})
    if kind == "session_open":
        service, user, by = m.groups()
        return Event(time, kind, f"{service} session opened for {user}", ev, user, data={"service": service, "by": by})
    if kind == "session_close":
        service, user = m.groups()
        return Event(time, kind, f"{service} session closed for {user}", ev, user, data={"service": service})
    if kind == "sudo_failed":
        user, attempts, command = m.groups()
        return Event(time, kind, f"{user} failed sudo password {attempts}x for: {command}", ev, user, data={"command": command})
    if kind == "sudo_command":
        user, tty, pwd, target, command = m.groups()
        return Event(time, kind, f"{user} ran as {target}: {command}", ev, user,
                     data={"tty": tty, "pwd": pwd, "target_user": target, "command": command})
    if kind == "su_success":
        target, by = m.groups()
        return Event(time, kind, f"{by} switched to {target} via su", ev, by, data={"target_user": target})
    if kind == "user_added":
        name, uid, gid, home, shell = m.groups()
        return Event(time, kind, f"user {name} created (UID {uid}, shell {shell})", ev, name,
                     data={"uid": int(uid), "gid": int(gid), "home": home, "shell": shell})
    if kind == "group_added":
        name, gid = m.groups()
        return Event(time, kind, f"group {name} created (GID {gid})", ev, data={"group": name})
    if kind == "group_member_added":
        user, shadow, group = m.groups()
        return Event(time, kind, f"{user} added to group {group}", ev, user, data={"group": group, "shadow": bool(shadow)})
    if kind == "user_deleted":
        return Event(time, kind, f"user {m.group(1)} deleted", ev, m.group(1))
    if kind == "password_changed":
        return Event(time, kind, f"password changed for {m.group(1)}", ev, m.group(1))
    raise ValueError(kind)


def _first_bsd_month(files: list[SourceFile]) -> int | None:
    for src in files:
        for line in src.lines:
            token = line[:3]
            if token in MONTHS and not line[:4].isdigit():
                return MONTHS[token]
    return None


def parse_auth_logs(files: list[SourceFile], year: int | None = None) -> list[Event]:
    """Parse auth logs (oldest file first). Unrecognised lines are skipped, not guessed."""
    years = YearTracker(year if year is not None else default_base_year(_first_bsd_month(files)))
    events: list[Event] = []
    for src in files:
        for number, line in enumerate(src.lines, start=1):
            parsed = parse_syslog_line(line, years)
            if not parsed:
                continue
            time, _host, program, _pid, message = parsed
            for kind, prog_prefix, pattern in _RULES:
                if prog_prefix and not program.startswith(prog_prefix):
                    continue
                match = pattern.search(message)
                if match:
                    events.append(_event(kind, match, time, Evidence(src.rel, number, line)))
                    break
    events.sort(key=lambda e: e.time)
    return events
