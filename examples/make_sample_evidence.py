"""Generate the synthetic evidence set in examples/incident-web01/.

Story: an internet-facing server `web01`. A low-volume scanner probes it on Dec 3 (should NOT
be reported as brute force). On Dec 8 an attacker brute-forces SSH, logs in as `deploy`,
creates a backdoor admin account `sysupdate` with an SSH key, installs a cron job and tries
to clear the shell history. Later the attacker returns through the backdoor key.
Legitimate admin activity (anna) runs throughout.

All IP addresses are from documentation ranges (RFC 5737); nothing here is real.
Run:  python examples/make_sample_evidence.py
"""

from __future__ import annotations

import gzip
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent / "incident-web01"
HOST = "web01"
ATTACKER = "203.0.113.77"
RETURN_IP = "198.51.100.200"
SCANNER = "198.51.100.23"
ADMIN = "10.0.0.5"
rng = random.Random(1208)


def line(ts: datetime, proc: str, msg: str) -> str:
    return f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} {HOST} {proc}: {msg}"


def admin_day(day: datetime, pid: int, hour: int = 9) -> list[tuple[datetime, str]]:
    start = day.replace(hour=hour, minute=rng.randint(0, 40), second=rng.randint(0, 59))
    port = rng.randint(50000, 60000)
    out = [
        (start, line(start, f"sshd[{pid}]", f"Accepted publickey for anna from {ADMIN} port {port} ssh2: ED25519 SHA256:q1Xf3kqY8")),
        (start, line(start, f"sshd[{pid}]", "pam_unix(sshd:session): session opened for user anna(uid=1000) by (uid=0)")),
    ]
    t = start + timedelta(minutes=rng.randint(3, 20))
    cmd = rng.choice(["/usr/bin/apt-get update", "/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u nginx"])
    out.append((t, line(t, "sudo", f"   anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND={cmd}")))
    out.append((t, line(t, "sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by anna(uid=1000)")))
    end = t + timedelta(minutes=rng.randint(5, 30))
    out.append((end, line(end, f"sshd[{pid}]", f"Received disconnect from {ADMIN} port {port}:11: disconnected by user")))
    out.append((end, line(end, f"sshd[{pid}]", "pam_unix(sshd:session): session closed for user anna")))
    return out


def cron_hourly(day: datetime, pid: int) -> list[tuple[datetime, str]]:
    out = []
    for hour in (3, 15):
        t = day.replace(hour=hour, minute=17, second=1)
        out.append((t, line(t, f"CRON[{pid + hour}]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")))
        out.append((t, line(t, f"CRON[{pid + hour}]", "pam_unix(cron:session): session closed for user root")))
    return out


def render(entries: list[tuple[datetime, str]]) -> str:
    return "\n".join(text for _, text in sorted(entries, key=lambda e: e[0])) + "\n"


def build_old_log() -> str:  # Nov 30 - Dec 1 -> auth.log.2.gz
    entries = []
    for i, day in enumerate([datetime(2026, 11, 30), datetime(2026, 12, 1)]):
        entries += admin_day(day, 1000 + i * 50) + cron_hourly(day, 1100 + i * 50)
    return render(entries)


def build_previous_log() -> str:  # Dec 2 - Dec 7 -> auth.log.1
    entries = []
    for i in range(6):
        day = datetime(2026, 12, 2 + i)
        entries += admin_day(day, 1300 + i * 50) + cron_hourly(day, 1320 + i * 50)
    # Low-volume internet scanner: 4 attempts, below the brute-force threshold.
    t = datetime(2026, 12, 3, 14, 2, 11)
    for user in ("admin", "root", "pi", "ubuntu"):
        port = rng.randint(30000, 65000)
        if user in ("admin", "pi", "ubuntu"):
            entries.append((t, line(t, "sshd[1777]", f"Invalid user {user} from {SCANNER} port {port}")))
            entries.append((t, line(t, "sshd[1777]", f"Failed password for invalid user {user} from {SCANNER} port {port} ssh2")))
        else:
            entries.append((t, line(t, "sshd[1777]", f"Failed password for root from {SCANNER} port {port} ssh2")))
        t += timedelta(seconds=rng.randint(20, 90))
    return render(entries)


def build_current_log() -> str:  # Dec 8 -> auth.log
    day = datetime(2026, 12, 8)
    entries = admin_day(day, 2000, hour=1)  # legitimate late-night admin session before the attack

    def add(h, m, s, proc, msg):
        t = day.replace(hour=h, minute=m, second=s)
        entries.append((t, line(t, proc, msg)))

    t = day.replace(hour=2, minute=10, second=3)
    pid, cutoff = 2200, day.replace(hour=2, minute=14, second=40)
    while t <= cutoff:
        user = rng.choice(["root", "admin", "test", "ubuntu", "deploy", "oracle", "git"])
        port = rng.randint(40000, 65000)
        pid += 1
        if user in ("admin", "test", "ubuntu", "oracle", "git"):
            entries.append((t, line(t, f"sshd[{pid}]", f"Invalid user {user} from {ATTACKER} port {port}")))
            entries.append((t, line(t, f"sshd[{pid}]", f"Failed password for invalid user {user} from {ATTACKER} port {port} ssh2")))
        else:
            entries.append((t, line(t, f"sshd[{pid}]", f"Failed password for {user} from {ATTACKER} port {port} ssh2")))
        t += timedelta(seconds=rng.randint(4, 9))

    add(2, 14, 52, "sshd[2290]", f"Accepted password for deploy from {ATTACKER} port 51877 ssh2")
    add(2, 14, 52, "sshd[2290]", "pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)")
    add(2, 16, 10, "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash sysupdate")
    add(2, 16, 10, "useradd[2390]", "new group: name=sysupdate, GID=1002")
    add(2, 16, 10, "useradd[2390]", "new user: name=sysupdate, UID=1002, GID=1002, home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/1")
    add(2, 17, 2, "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo sysupdate")
    add(2, 17, 2, "usermod[2395]", "add 'sysupdate' to group 'sudo'")
    add(2, 17, 2, "usermod[2395]", "add 'sysupdate' to shadow group 'sudo'")
    add(2, 17, 40, "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/mkdir -p /home/sysupdate/.ssh")
    add(2, 17, 58, "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/tee /home/sysupdate/.ssh/authorized_keys")
    add(2, 18, 45, "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/tee -a /etc/crontab")
    add(2, 21, 13, "sshd[2290]", f"Received disconnect from {ATTACKER} port 51877:11: disconnected by user")
    add(2, 21, 13, "sshd[2290]", "pam_unix(sshd:session): session closed for user deploy")
    entries += cron_hourly(day, 2400)
    # The attacker returns later through the backdoor account's key.
    add(4, 2, 33, "sshd[2510]", f"Accepted publickey for sysupdate from {RETURN_IP} port 40122 ssh2: ED25519 SHA256:Zt9pW0aLk")
    add(4, 2, 33, "sshd[2510]", "pam_unix(sshd:session): session opened for user sysupdate(uid=1002) by (uid=0)")
    add(4, 3, 10, "sudo", "sysupdate : TTY=pts/0 ; PWD=/home/sysupdate ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    add(4, 6, 51, "sshd[2510]", f"Received disconnect from {RETURN_IP} port 40122:11: disconnected by user")
    entries += admin_day(day, 2600)
    return render(entries)


FILES = {
    "etc/passwd": "\n".join([
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin",
        "anna:x:1000:1000:Anna Admin:/home/anna:/bin/bash",
        "deploy:x:1001:1001:Deploy User:/home/deploy:/bin/bash",
        "sysupdate:x:1002:1002::/home/sysupdate:/bin/bash",
    ]) + "\n",
    "etc/group": "\n".join([
        "root:x:0:",
        "adm:x:4:anna",
        "sudo:x:27:anna,sysupdate",
        "www-data:x:33:",
        "anna:x:1000:",
        "deploy:x:1001:",
        "sysupdate:x:1002:",
    ]) + "\n",
    "etc/crontab": "\n".join([
        "# /etc/crontab: system-wide crontab",
        "SHELL=/bin/sh",
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
        "",
        "# m h dom mon dow user  command",
        "17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly",
        "25 6    * * *   root    test -x /usr/sbin/anacron || run-parts --report /etc/cron.daily",
        "47 6    * * 7   root    test -x /usr/sbin/anacron || run-parts --report /etc/cron.weekly",
        "*/5 * * * * root /usr/local/lib/.cache/sysupd >/dev/null 2>&1",
    ]) + "\n",
    "home/deploy/.bash_history": "\n".join([
        "id",
        "uname -a",
        "sudo -l",
        "sudo useradd -m -s /bin/bash sysupdate",
        "sudo usermod -aG sudo sysupdate",
        "sudo mkdir -p /home/sysupdate/.ssh",
        "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnly kali@kali' | sudo tee /home/sysupdate/.ssh/authorized_keys",
        "echo '*/5 * * * * root /usr/local/lib/.cache/sysupd >/dev/null 2>&1' | sudo tee -a /etc/crontab",
        "history -c",
    ]) + "\n",
    "home/anna/.bash_history": "\n".join([
        "sudo apt-get update",
        "sudo systemctl status nginx",
        "df -h",
        "sudo journalctl -u nginx --since today",
    ]) + "\n",
    "home/anna/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnnaLaptopKeyOnly anna@laptop\n",
    "home/sysupdate/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnly kali@kali\n",
}


def main() -> None:
    for rel, content in FILES.items():
        target = OUT / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    logs = OUT / "var" / "log"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "auth.log.2.gz").write_bytes(gzip.compress(build_old_log().encode(), mtime=0))
    (logs / "auth.log.1").write_text(build_previous_log(), encoding="utf-8")
    (logs / "auth.log").write_text(build_current_log(), encoding="utf-8")
    print(f"Sample evidence written to {OUT}")


if __name__ == "__main__":
    main()
