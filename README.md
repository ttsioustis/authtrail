# authtrail

**Reconstruct Linux intrusion timelines from auth logs and system files, with line-level evidence for every conclusion.**

authtrail reads `auth.log` (including rotated and gzipped files), `/etc/passwd`, `/etc/group`, crontabs,
shell histories and `authorized_keys`, then:

- detects SSH brute force, logins after brute force, backdoor accounts, privilege escalation,
  cron and SSH-key persistence, and history tampering
- correlates them into an incident timeline
- links **every finding and timeline entry to the exact `file:line`** it was derived from, so each
  conclusion can be checked by hand
- records a SHA-256 hash of every evidence file it read

It works on a live system (`/`) or offline on a mounted disk image or a folder of collected files.
It never writes to the analysed root. Pure Python 3.10+, no dependencies.

## Example

The repository includes a synthetic incident (`examples/incident-web01`): an attacker brute-forces SSH,
gets into `deploy`, creates a backdoor admin account with an SSH key, installs a cron job, tries to
clear the shell history, and returns later through the backdoor. Normal admin activity and a
low-volume scanner are mixed in as noise.

```
$ authtrail analyze examples/incident-web01

Findings: 2 critical, 6 high, 3 medium
Attacker IPs: 198.51.100.200, 203.0.113.77
Compromised accounts: deploy
Backdoor accounts (created by the attacker): sysupdate

FINDINGS
  1. [CRITICAL] Account 'deploy' compromised: successful login after brute force  [2026-12-08 02:14:52]
     deploy logged in from 203.0.113.77 via password at 2026-12-08 02:14:52, after 42 failed attempts from the same address.
       var/log/auth.log:8    Dec  8 02:10:03 web01 sshd[2201]: Failed password for invalid user ubuntu from 203.0.113.77 ...
       var/log/auth.log:80   Dec  8 02:14:36 web01 sshd[2242]: Failed password for invalid user oracle from 203.0.113.77 ...
       var/log/auth.log:81   Dec  8 02:14:52 web01 sshd[2290]: Accepted password for deploy from 203.0.113.77 port 51877 ssh2
  2. [CRITICAL] Backdoor account 'sysupdate' used to log in from 198.51.100.200  [2026-12-08 04:02:33]
  ...

TIMELINE
  ! 2026-12-08 02:10:03  42 failed SSH logins from 203.0.113.77 (until 02:14:36; users: admin, deploy, ...)
  ! 2026-12-08 02:14:52  SSH login as deploy from 203.0.113.77 (password)        <var/log/auth.log:81>
  ! 2026-12-08 02:16:10  deploy ran as root: /usr/sbin/useradd -m -s /bin/bash sysupdate   <var/log/auth.log:83>
  ...
```

The full Markdown report for this incident is in [`examples/sample-report.md`](examples/sample-report.md).

## Installation

```bash
git clone https://github.com/ttsioustis/authtrail.git
cd authtrail
pip install .            # or run without installing: python -m authtrail ...
```

## Usage

```bash
# Analyse the live system (reading /var/log/auth.log usually requires root)
sudo authtrail analyze

# Analyse collected evidence or a mounted image offline
authtrail analyze /mnt/evidence/web01

# Incident report draft as Markdown, or JSON for other tools
authtrail analyze /mnt/evidence/web01 --format md -o report.md
authtrail analyze /mnt/evidence/web01 --format json -o report.json

# Investigate manually: all parsed events for an IP or user
authtrail timeline /mnt/evidence/web01 --ip 203.0.113.77
authtrail timeline /mnt/evidence/web01 --user deploy --all

# List the evidence files found, with SHA-256 hashes
authtrail sources /mnt/evidence/web01
```

| Option | Meaning |
|--------|---------|
| `--year 2026` | Year of the oldest entry. Traditional syslog timestamps have no year; the default assumes the most recent past year and handles Dec to Jan rollover. |
| `--threshold 10 --window 10` | Failed logins from one IP within N minutes that count as brute force. |
| `--min-severity high` | Hide lower-severity findings. |
| `--full-timeline` | Include unflagged (normal) events in the timeline. |

Exit code: `0` = no high or critical findings, `1` = high or critical findings present (useful in scripts).

## Detection rules

| Rule | Severity | Logic |
|------|----------|-------|
| `ssh_bruteforce` | medium | At least `threshold` failed logins from one IP within `window` minutes |
| `login_after_bruteforce` | critical | Successful login from an IP that brute-forced in the previous 24 h |
| `root_password_login` | high | Direct SSH root login with a password |
| `privileged_commands_in_attacker_session` | high | sudo/su by a compromised account between its login and disconnect |
| `account_created` | medium / high | New user; high if created by sudo inside an attacker session (backdoor) |
| `backdoor_account_login` | critical | Login through an account the attacker created |
| `uid0_account` | critical | Any account other than root with UID 0 |
| `privileged_group_membership` | medium / high | User added to sudo, wheel, adm, docker, ...; high for backdoor accounts or attacker sessions |
| `suspicious_cron_job` | high | Cron command runs from hidden or world-writable paths, pipes downloads into a shell, decodes base64, opens reverse shells |
| `ssh_key_persistence` | medium / high | authorized_keys for root or for attacker-created accounts |
| `history_tampering` | medium | `history -c`, `unset HISTFILE`, history linked to /dev/null, ... |
| `history_persistence_commands` | medium | Account creation, group changes, cron or key edits in shell history |

Design principles:

- **Evidence first:** a finding without a verifiable source line is not reported.
- **Transparent rules:** each rule is a few lines of readable code with fixed severity logic.
- **Unknown lines are skipped, never guessed.** `authtrail timeline --all` shows everything that was parsed.
- **Noise awareness:** a few failed logins from internet scanners do not trigger the brute-force rule,
  and an ordinary new user logging in is not treated as a backdoor.

## Supported inputs

| Source | Paths (relative to root) |
|--------|--------------------------|
| Auth logs | `var/log/auth.log*` (Debian/Ubuntu), `var/log/secure*` (RHEL/Fedora), rotated and `.gz` |
| Timestamp formats | Traditional `Dec  8 02:14:52` and ISO `2026-12-08T02:14:52.123456+01:00` (current Ubuntu/Debian rsyslog) |
| Accounts | `etc/passwd`, `etc/group` |
| Cron | `etc/crontab`, `etc/cron.d/*`, `var/spool/cron/crontabs/*`, `var/spool/cron/*` |
| Shell history | `root/.bash_history`, `home/*/.bash_history`, `.zsh_history` |
| SSH keys | `root/.ssh/authorized_keys`, `home/*/.ssh/authorized_keys` |

## Testing

```bash
python -m unittest discover -s tests -v
```

The tests cover both timestamp formats, year rollover, gzipped logs, the threshold boundary, false-positive
cases (a clean system, a legitimate new user), and check that **every cited evidence reference points to
exactly the quoted line**.

authtrail was also tested against real logs: a local OpenSSH server with rsyslog was brute-forced
with password guessing, and authtrail identified the brute force, the compromised account and the
attacker session from the unmodified `/var/log/auth.log` (ISO timestamp format).

## Limitations

- Correlation is based on auth logs and static files. It does not parse the systemd journal binary
  format directly (export with `journalctl -o short-iso > auth.log` first), and it does not analyse
  process execution, network captures or file system timelines.
- Attackers with root can edit or delete logs. Missing or altered logs limit what can be shown;
  authtrail reports what the evidence supports and nothing more.
- The sample incident in `examples/` is synthetic. All IPs are from documentation ranges (RFC 5737).

## License

MIT
