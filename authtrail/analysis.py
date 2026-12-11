"""Detection rules and correlation.

Rules are deliberately transparent: each one is a few lines, has a fixed severity logic,
and attaches the evidence lines it relied on. No scoring magic, so every finding can be
checked by hand.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from authtrail.collect import Collection, SourceFile, collect
from authtrail.models import Event, Evidence, Finding, TimelineEntry, severity_rank
from authtrail.parsers.auth import NOISE_KINDS, parse_auth_logs
from authtrail.parsers.system import (
    parse_authorized_keys,
    parse_crontab,
    parse_group,
    parse_history,
    parse_passwd,
)

PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd"}

SUSPICIOUS_COMMAND = [
    (re.compile(r"(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b"), "downloads and executes a script"),
    (re.compile(r"base64\s+(-d|--decode)"), "decodes base64 payload"),
    (re.compile(r"\b(nc|ncat|netcat)\b.*\s-(e|c)\s"), "netcat with command execution (reverse shell)"),
    (re.compile(r"/dev/tcp/"), "bash /dev/tcp connection (reverse shell)"),
    (re.compile(r"(^|[\s'\"])/(tmp|var/tmp|dev/shm)/\S+"), "runs from a world-writable directory"),
    (re.compile(r"(^|\s)/(\S+/)*\.[^/\s]+(/\S*)?"), "runs from a hidden path"),
]

HISTORY_TAMPERING = [
    (re.compile(r"\bhistory\s+-c\b"), "clears shell history"),
    (re.compile(r"\bunset\s+HISTFILE\b"), "disables history file"),
    (re.compile(r"\bHIST(FILE)?SIZE=0\b"), "sets history size to zero"),
    (re.compile(r"\brm\b.*\.(bash|zsh)_history"), "deletes history file"),
    (re.compile(r"ln\s+-sf?\s+/dev/null\s+\S*_history"), "links history to /dev/null"),
]

PERSISTENCE_COMMAND = re.compile(
    r"\b(useradd|adduser|usermod\s+-a?G|gpasswd\s+-a|passwd\s+\S|chpasswd|crontab\b|/etc/cron|authorized_keys|systemctl\s+enable)"
)
CRON_MODIFICATION = re.compile(r"(crontab\s|/etc/cron|/var/spool/cron)")
PRIV_GROUP_COMMAND = re.compile(r"\b(?:usermod\s+.*-a?G\s*(\S+)\s+(\S+)|gpasswd\s+-a\s+(\S+)\s+(\S+)|adduser\s+(\S+)\s+(\S+))")


@dataclass
class Session:
    user: str
    ip: str
    start: datetime
    end: datetime
    login: Event


@dataclass
class Report:
    root: str
    generated_at: datetime
    sources: list[SourceFile]
    unreadable: list[str]
    events: list[Event]
    findings: list[Finding]
    timeline: list[TimelineEntry]
    attacker_ips: list[str] = field(default_factory=list)
    compromised_accounts: list[str] = field(default_factory=list)
    new_accounts: list[str] = field(default_factory=list)
    backdoor_accounts: list[str] = field(default_factory=list)


def _cite(events: list[Event], limit: int = 6) -> list[Evidence]:
    """Cite the first few and the last event, so long series stay readable but verifiable."""
    if len(events) <= limit:
        return [e.evidence for e in events]
    return [e.evidence for e in events[: limit - 1]] + [events[-1].evidence]


def _max_in_window(times: list[datetime], window: timedelta) -> int:
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


class Analyzer:
    def __init__(self, collection: Collection, year: int | None, threshold: int, window: timedelta) -> None:
        self.c = collection
        self.threshold = threshold
        self.window = window
        self.events = parse_auth_logs(collection.auth_logs, year)
        self.accounts = parse_passwd(collection.passwd)
        self.groups = parse_group(collection.group)
        self.findings: list[Finding] = []
        self.attacker_ips: set[str] = set()
        self.sessions: list[Session] = []
        self.new_accounts: dict[str, Event] = {}
        self.backdoor_accounts: set[str] = set()  # created inside an attacker session
        self.bruteforce: dict[str, list[Event]] = {}

    # ---- rules -------------------------------------------------------------

    def detect_bruteforce(self) -> None:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for e in self.events:
            if e.kind == "ssh_failed" and e.ip:
                by_ip[e.ip].append(e)
        for ip, fails in by_ip.items():
            peak = _max_in_window([e.time for e in fails], self.window)
            if peak < self.threshold:
                continue
            self.bruteforce[ip] = fails
            users = sorted({e.user for e in fails if e.user})
            minutes = int(self.window.total_seconds() // 60)
            self.findings.append(Finding(
                "ssh_bruteforce", "medium", f"SSH password brute force from {ip}",
                f"{len(fails)} failed logins between {fails[0].time:%Y-%m-%d %H:%M:%S} and {fails[-1].time:%H:%M:%S} "
                f"(peak {peak} within {minutes} min), targeting: {', '.join(users)}.",
                _cite(fails), fails[0].time))

    def detect_compromise(self) -> None:
        disconnects = [e for e in self.events if e.kind == "ssh_disconnect"]
        for login in (e for e in self.events if e.kind == "ssh_accepted"):
            prior = [f for f in self.bruteforce.get(login.ip, []) if login.time - timedelta(hours=24) <= f.time <= login.time]
            end = next((d.time for d in disconnects
                        if d.ip == login.ip and d.time >= login.time and d.data.get("port") == login.data.get("port")),
                       login.time + timedelta(hours=6))
            if len(prior) >= self.threshold:
                self.attacker_ips.add(login.ip)
                self.sessions.append(Session(login.user, login.ip, login.time, end, login))
                self.findings.append(Finding(
                    "login_after_bruteforce", "critical",
                    f"Account '{login.user}' compromised: successful login after brute force",
                    f"{login.user} logged in from {login.ip} via {login.data.get('method')} at {login.time:%Y-%m-%d %H:%M:%S}, "
                    f"after {len(prior)} failed attempts from the same address.",
                    [prior[0].evidence, prior[-1].evidence, login.evidence], login.time))
            elif login.user == "root" and login.data.get("method") == "password":
                self.findings.append(Finding(
                    "root_password_login", "high", f"Direct root login with password from {login.ip}",
                    "Root logged in over SSH with a password. Password-based root login should normally be disabled.",
                    [login.evidence], login.time))

    def _in_attacker_session(self, e: Event) -> Session | None:
        return next((s for s in self.sessions if e.user == s.user and s.start <= e.time <= s.end), None)

    def detect_session_activity(self) -> None:
        for s in self.sessions:
            cmds = [e for e in self.events if e.kind in ("sudo_command", "sudo_failed", "su_success")
                    and e.user == s.user and s.start <= e.time <= s.end]
            if cmds:
                listing = "; ".join(e.data.get("command", e.summary) for e in cmds[:8])
                self.findings.append(Finding(
                    "privileged_commands_in_attacker_session", "high",
                    f"Privileged commands run in the attacker's session as '{s.user}'",
                    f"{len(cmds)} sudo/su actions between {s.start:%H:%M:%S} and {s.end:%H:%M:%S}: {listing}",
                    _cite(cmds, 8), cmds[0].time))

    def detect_accounts(self) -> None:
        for e in (e for e in self.events if e.kind == "user_added"):
            self.new_accounts[e.user] = e
            creator = next((c for c in self.events if c.kind == "sudo_command" and e.user in c.data["command"]
                            and re.search(r"\b(useradd|adduser)\b", c.data["command"])
                            and timedelta(0) <= e.time - c.time <= timedelta(minutes=5)), None)
            session = self._in_attacker_session(creator) if creator else None
            if session:
                self.backdoor_accounts.add(e.user)
            severity = "high" if session else "medium"
            how = f" by {creator.user} via sudo" if creator else ""
            context = f" during the attacker session from {session.ip}" if session else ""
            evidence = ([creator.evidence] if creator else []) + [e.evidence]
            self.findings.append(Finding(
                "account_created", severity, f"New account '{e.user}' created{context}",
                f"User {e.user} (UID {e.data['uid']}, shell {e.data['shell']}) was created{how} at {e.time:%Y-%m-%d %H:%M:%S}.",
                evidence, e.time))

        for acc in self.accounts:
            if acc.uid == 0 and acc.name != "root":
                self.findings.append(Finding(
                    "uid0_account", "critical", f"Account '{acc.name}' has UID 0 (root privileges)",
                    "A second account with UID 0 has full root rights and is a classic backdoor.", [acc.evidence]))

    def detect_backdoor_logins(self) -> None:
        disconnects = [e for e in self.events if e.kind == "ssh_disconnect"]
        for login in (e for e in self.events if e.kind == "ssh_accepted"):
            created = self.new_accounts.get(login.user)
            if login.user not in self.backdoor_accounts or login.time < created.time:
                continue
            end = next((d.time for d in disconnects
                        if d.ip == login.ip and d.time >= login.time and d.data.get("port") == login.data.get("port")),
                       login.time + timedelta(hours=6))
            self.attacker_ips.add(login.ip)
            self.sessions.append(Session(login.user, login.ip, login.time, end, login))
            self.findings.append(Finding(
                "backdoor_account_login", "critical", f"Backdoor account '{login.user}' used to log in from {login.ip}",
                f"{login.user} was created at {created.time:%Y-%m-%d %H:%M:%S} and logged in at {login.time:%Y-%m-%d %H:%M:%S} "
                f"via {login.data.get('method')} from {login.ip}.",
                [created.evidence, login.evidence], login.time))

    def detect_privileged_groups(self) -> None:
        seen: set[tuple[str, str]] = set()
        for e in self.events:
            pair, evidence = None, None
            if e.kind == "group_member_added" and e.data["group"] in PRIVILEGED_GROUPS:
                pair, evidence = (e.user, e.data["group"]), e
            elif e.kind == "sudo_command" and (m := PRIV_GROUP_COMMAND.search(e.data["command"])):
                g = [x for x in m.groups() if x]
                group, user = (g[0], g[1]) if "usermod" in e.data["command"] else (g[1], g[0])
                if group in PRIVILEGED_GROUPS:
                    pair, evidence = (user, group), e
            if not pair or pair in seen:
                continue
            seen.add(pair)
            user, group = pair
            session = self._in_attacker_session(evidence) if evidence.kind == "sudo_command" else None
            backdoor = user in self.backdoor_accounts
            severity = "high" if (session or backdoor) else "medium"
            refs = [evidence.evidence] + [g.evidence for g in self.groups if g.name == group and user in g.members]
            self.findings.append(Finding(
                "privileged_group_membership", severity, f"'{user}' added to privileged group '{group}'",
                f"Membership in '{group}' grants administrative rights."
                + (" The account was created during the incident." if backdoor else ""),
                refs, evidence.time))

    def detect_cron(self) -> None:
        cron_edits = [e for e in self.events if e.kind == "sudo_command" and CRON_MODIFICATION.search(e.data["command"])]
        for src, has_user in self.c.crontabs:
            for entry in parse_crontab(src, has_user):
                reasons = [label for pattern, label in SUSPICIOUS_COMMAND if pattern.search(entry.command)]
                if not reasons:
                    continue
                self.findings.append(Finding(
                    "suspicious_cron_job", "high", f"Suspicious cron job running as {entry.user}",
                    f"'{entry.command}' scheduled '{entry.schedule}': {', '.join(reasons)}."
                    + (" Cron files were modified via sudo during the period analysed." if cron_edits else ""),
                    [entry.evidence] + [e.evidence for e in cron_edits]))

    def detect_history(self) -> None:
        for src, owner in self.c.histories:
            lines = parse_history(src, owner)
            tampering = [(h, label) for h in lines for p, label in HISTORY_TAMPERING if p.search(h.command)]
            if tampering:
                self.findings.append(Finding(
                    "history_tampering", "medium", f"Shell history tampering by {owner}",
                    "; ".join(sorted({label for _, label in tampering})) + ". Commands written before the attempt may still be present.",
                    [h.evidence for h, _ in tampering]))
            notable = [h for h in lines if PERSISTENCE_COMMAND.search(h.command)
                       or any(p.search(h.command) for p, _ in SUSPICIOUS_COMMAND[:4])]
            if notable:
                self.findings.append(Finding(
                    "history_persistence_commands", "medium", f"Persistence-related commands in {owner}'s shell history",
                    "; ".join(h.command for h in notable[:6]), [h.evidence for h in notable]))

    def detect_keys(self) -> None:
        for src, owner in self.c.authorized_keys:
            keys = parse_authorized_keys(src, owner)
            if keys and (owner in self.backdoor_accounts or owner == "root"):
                why = "an account created by the attacker" if owner in self.backdoor_accounts else "root"
                self.findings.append(Finding(
                    "ssh_key_persistence", "high" if owner in self.backdoor_accounts else "medium",
                    f"SSH authorized key(s) for {owner}",
                    f"{len(keys)} key(s) allow passwordless login to {why}: "
                    + ", ".join(f"{k.key_type} {k.comment}".strip() for k in keys),
                    [k.evidence for k in keys]))

    # ---- correlation and timeline -------------------------------------------

    def flag_events(self) -> None:
        for e in self.events:
            e.flagged = bool(
                (e.ip and e.ip in self.attacker_ips)
                or self._in_attacker_session(e)
                or (e.user in self.backdoor_accounts and e.kind != "session_close")
            )

    def build_timeline(self, full: bool) -> list[TimelineEntry]:
        entries = []
        for ip, fails in self.bruteforce.items():
            users = ", ".join(sorted({e.user for e in fails if e.user}))
            entries.append(TimelineEntry(fails[0].time,
                                         f"{len(fails)} failed SSH logins from {ip} (until {fails[-1].time:%H:%M:%S}; users: {users})",
                                         [fails[0].evidence, fails[-1].evidence], True))
        seen: set[tuple[datetime, str]] = set()
        for e in self.events:
            if e.kind in NOISE_KINDS or (not full and not e.flagged) or (e.time, e.summary) in seen:
                continue
            seen.add((e.time, e.summary))
            entries.append(TimelineEntry(e.time, e.summary, [e.evidence], e.flagged))
        entries.sort(key=lambda t: (t.time, not t.flagged))
        return entries

    def run(self, full_timeline: bool = False) -> tuple[list[Finding], list[TimelineEntry]]:
        self.detect_bruteforce()
        self.detect_compromise()
        self.detect_accounts()
        self.detect_backdoor_logins()
        self.detect_session_activity()
        self.detect_privileged_groups()
        self.detect_cron()
        self.detect_history()
        self.detect_keys()
        self.flag_events()
        far_future = datetime.max
        self.findings.sort(key=lambda f: (severity_rank(f.severity), f.time or far_future))
        return self.findings, self.build_timeline(full_timeline)


def analyze(root: Path, year: int | None = None, threshold: int = 10, window_minutes: int = 10,
            full_timeline: bool = False) -> Report:
    collection = collect(root)
    analyzer = Analyzer(collection, year, threshold, timedelta(minutes=window_minutes))
    findings, timeline = analyzer.run(full_timeline)
    compromised = sorted({s.user for s in analyzer.sessions if s.user not in analyzer.backdoor_accounts})
    return Report(
        root=str(root),
        generated_at=datetime.now().replace(microsecond=0),
        sources=collection.all_files,
        unreadable=collection.unreadable,
        events=analyzer.events,
        findings=findings,
        timeline=timeline,
        attacker_ips=sorted(analyzer.attacker_ips),
        compromised_accounts=compromised,
        new_accounts=sorted(analyzer.new_accounts),
        backdoor_accounts=sorted(analyzer.backdoor_accounts),
    )
