"""Tests for parsing, detection and reporting.  Run: python -m unittest discover -s tests -v"""

from __future__ import annotations

import gzip
import json
import shutil
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from authtrail.analysis import analyze
from authtrail.cli import main
from authtrail.collect import collect
from authtrail.parsers.auth import parse_auth_logs
from authtrail.parsers.system import parse_crontab
from authtrail.timeutil import YearTracker, default_base_year, parse_syslog_line

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "incident-web01"


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if rel.endswith(".gz"):
            path.write_bytes(gzip.compress(content.encode()))
        else:
            path.write_text(content)


class TempRootTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.root)


class TimestampTests(unittest.TestCase):
    def test_bsd_format(self):
        parsed = parse_syslog_line("Dec  8 02:14:52 web01 sshd[2290]: Accepted password for x", YearTracker(2026))
        self.assertEqual(parsed[0], datetime(2026, 12, 8, 2, 14, 52))
        self.assertEqual(parsed[2:4], ("sshd", "2290"))

    def test_iso_format_with_offset(self):
        parsed = parse_syslog_line("2026-12-08T02:14:52.123456+01:00 web01 sudo:   anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
                                   YearTracker(2000))
        self.assertEqual(parsed[0], datetime(2026, 12, 8, 2, 14, 52))
        self.assertEqual(parsed[2], "sudo")

    def test_year_rollover(self):
        years = YearTracker(2026)
        first = parse_syslog_line("Dec 31 23:59:59 h sshd[1]: x", years)[0]
        second = parse_syslog_line("Jan  1 00:00:05 h sshd[1]: x", years)[0]
        self.assertEqual((first.year, second.year), (2026, 2027))

    def test_default_year_never_in_future(self):
        self.assertEqual(default_base_year(11, now=datetime(2027, 2, 1)), 2026)
        self.assertEqual(default_base_year(1, now=datetime(2027, 2, 1)), 2027)

    def test_non_syslog_line_ignored(self):
        self.assertIsNone(parse_syslog_line("random garbage", YearTracker(2026)))


class ParserTests(TempRootTest):
    def test_events_from_gz_and_plain_logs_in_order(self):
        write_tree(self.root, {
            "var/log/auth.log.2.gz": "Dec  1 10:00:00 h sshd[1]: Accepted publickey for anna from 10.0.0.5 port 1 ssh2\n",
            "var/log/auth.log": "Dec  2 10:00:00 h sudo:   anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/bin/id\n",
        })
        events = parse_auth_logs(collect(self.root).auth_logs, year=2026)
        self.assertEqual([e.kind for e in events], ["ssh_accepted", "sudo_command"])
        self.assertEqual(events[0].evidence.ref, "var/log/auth.log.2.gz:1")
        self.assertEqual(events[1].data["command"], "/usr/bin/id")

    def test_unknown_lines_are_skipped_not_guessed(self):
        write_tree(self.root, {"var/log/auth.log": "Dec  2 10:00:00 h systemd-logind[1]: New seat seat0.\n"})
        self.assertEqual(parse_auth_logs(collect(self.root).auth_logs, year=2026), [])

    def test_crontab_parsing(self):
        write_tree(self.root, {
            "etc/crontab": "SHELL=/bin/sh\n# comment\n*/5 * * * * root /opt/job.sh\n@reboot root /bin/true\n",
            "var/spool/cron/crontabs/bob": "0 1 * * * /home/bob/backup.sh\n",
        })
        c = collect(self.root)
        entries = [e for src, has_user in c.crontabs for e in parse_crontab(src, has_user)]
        self.assertEqual([(e.user, e.command) for e in entries],
                         [("root", "/opt/job.sh"), ("root", "/bin/true"), ("bob", "/home/bob/backup.sh")])


class SampleIncidentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze(SAMPLE, year=2026)
        cls.rules = {f.rule for f in cls.report.findings}

    def test_reconstructs_the_attack(self):
        self.assertEqual(self.report.compromised_accounts, ["deploy"])
        self.assertEqual(self.report.new_accounts, ["sysupdate"])
        self.assertEqual(self.report.backdoor_accounts, ["sysupdate"])
        self.assertEqual(self.report.attacker_ips, ["198.51.100.200", "203.0.113.77"])
        for rule in ("ssh_bruteforce", "login_after_bruteforce", "account_created", "privileged_group_membership",
                     "suspicious_cron_job", "ssh_key_persistence", "backdoor_account_login", "history_tampering"):
            self.assertIn(rule, self.rules)

    def test_noise_is_not_reported(self):
        text = json.dumps([f.to_dict() for f in self.report.findings])
        self.assertNotIn("198.51.100.23", text)  # 4 scanner attempts: below the threshold
        self.assertFalse(any("anna" in f.title for f in self.report.findings))

    def test_every_evidence_reference_points_to_the_quoted_line(self):
        files = {s.rel: s.lines for s in collect(SAMPLE).all_files}
        for finding in self.report.findings:
            for ev in finding.evidence:
                self.assertEqual(files[ev.path][ev.line - 1], ev.text, ev.ref)

    def test_timeline_is_chronological_and_flagged(self):
        times = [t.time for t in self.report.timeline]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all(t.flagged for t in self.report.timeline))

    def test_findings_sorted_by_severity(self):
        order = ["critical", "high", "medium", "low", "info"]
        ranks = [order.index(f.severity) for f in self.report.findings]
        self.assertEqual(ranks, sorted(ranks))


class RuleTests(TempRootTest):
    def test_uid0_backdoor(self):
        write_tree(self.root, {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"})
        findings = analyze(self.root, year=2026).findings
        self.assertEqual([(f.rule, f.severity) for f in findings], [("uid0_account", "critical")])

    def test_threshold_boundary(self):
        lines = [f"Dec  8 02:10:{i:02d} h sshd[1]: Failed password for root from 192.0.2.9 port {1000 + i} ssh2" for i in range(9)]
        write_tree(self.root, {"var/log/auth.log": "\n".join(lines) + "\n"})
        self.assertEqual(analyze(self.root, year=2026, threshold=10).findings, [])
        self.assertEqual([f.rule for f in analyze(self.root, year=2026, threshold=9).findings], ["ssh_bruteforce"])

    def test_legitimate_new_user_login_is_not_a_backdoor(self):
        write_tree(self.root, {"var/log/auth.log": "\n".join([
            "Dec  8 09:00:00 h useradd[5]: new user: name=bob, UID=1003, GID=1003, home=/home/bob, shell=/bin/bash, from=/dev/pts/0",
            "Dec  8 09:30:00 h sshd[9]: Accepted publickey for bob from 10.0.0.8 port 4000 ssh2",
        ]) + "\n"})
        report = analyze(self.root, year=2026)
        self.assertEqual([(f.rule, f.severity) for f in report.findings], [("account_created", "medium")])
        self.assertEqual(report.backdoor_accounts, [])

    def test_clean_system_has_no_findings(self):
        write_tree(self.root, {
            "var/log/auth.log": "Dec  8 09:00:00 h sshd[1]: Accepted publickey for anna from 10.0.0.5 port 5 ssh2\n",
            "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n",
            "etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
        })
        report = analyze(self.root, year=2026)
        self.assertEqual((report.findings, report.timeline), ([], []))


class CliTests(unittest.TestCase):
    def test_json_output_and_exit_code(self):
        out = Path(tempfile.mkdtemp()) / "report.json"
        code = main(["analyze", str(SAMPLE), "--year", "2026", "--format", "json", "-o", str(out)])
        data = json.loads(out.read_text())
        self.assertEqual(code, 1)  # high/critical findings present
        self.assertEqual(data["compromised_accounts"], ["deploy"])
        shutil.rmtree(out.parent)

    def test_markdown_output(self):
        out = Path(tempfile.mkdtemp()) / "report.md"
        main(["analyze", str(SAMPLE), "--year", "2026", "--format", "md", "-o", str(out)])
        text = out.read_text()
        self.assertIn("# Incident analysis report", text)
        self.assertIn("`var/log/auth.log:81`", text)
        shutil.rmtree(out.parent)


if __name__ == "__main__":
    unittest.main()
