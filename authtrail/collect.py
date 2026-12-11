"""Locate and read evidence files under a root directory, strictly read-only.

The root is either `/` (live system) or a directory that mirrors a system's layout,
for example a mounted disk image or a folder of collected files.
"""

from __future__ import annotations

import gzip
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class SourceFile:
    rel: str
    path: Path
    lines: tuple[str, ...]
    sha256: str

    def to_dict(self) -> dict:
        return {"path": self.rel, "sha256": self.sha256, "lines": len(self.lines)}


@dataclass
class Collection:
    root: Path
    auth_logs: list[SourceFile] = field(default_factory=list)
    passwd: SourceFile | None = None
    group: SourceFile | None = None
    crontabs: list[tuple[SourceFile, bool]] = field(default_factory=list)  # (file, has_user_field)
    histories: list[tuple[SourceFile, str]] = field(default_factory=list)  # (file, owner)
    authorized_keys: list[tuple[SourceFile, str]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def all_files(self) -> list[SourceFile]:
        files = list(self.auth_logs)
        files += [f for f in (self.passwd, self.group) if f]
        files += [f for f, _ in self.crontabs] + [f for f, _ in self.histories] + [f for f, _ in self.authorized_keys]
        return files


def _rotation_index(path: Path) -> int:
    """auth.log -> 0, auth.log.1 -> 1, auth.log.2.gz -> 2 (higher means older)."""
    match = re.search(r"\.(\d+)(?:\.gz)?$", path.name)
    return int(match.group(1)) if match else 0


def _read(path: Path, root: Path, collection: Collection) -> SourceFile | None:
    try:
        raw = path.read_bytes()
    except OSError:
        collection.unreadable.append(path.relative_to(root).as_posix())
        return None
    digest = hashlib.sha256(raw).hexdigest()  # hash of the file as stored (chain of custody)
    if path.suffix == ".gz":
        try:
            raw = gzip.decompress(raw)
        except OSError:
            collection.unreadable.append(path.relative_to(root).as_posix())
            return None
    text = raw.decode("utf-8", errors="replace")
    return SourceFile(path.relative_to(root).as_posix(), path, tuple(text.splitlines()), digest)


def _home_dirs(root: Path) -> list[tuple[Path, str]]:
    homes = [(root / "root", "root")]
    if (root / "home").is_dir():
        homes += [(p, p.name) for p in sorted((root / "home").iterdir()) if p.is_dir()]
    return homes


def collect(root: Path) -> Collection:
    root = root.resolve()
    c = Collection(root=root)

    logs = []
    for pattern in ("var/log/auth.log*", "var/log/secure*"):
        logs += [p for p in root.glob(pattern) if p.is_file()]
    # Oldest first so events are naturally ordered and year rollover works.
    for path in sorted(logs, key=lambda p: (-_rotation_index(p), p.name)):
        if (src := _read(path, root, c)) is not None:
            c.auth_logs.append(src)

    for name in ("passwd", "group"):
        path = root / "etc" / name
        if path.is_file():
            setattr(c, name, _read(path, root, c))

    cron_files = [(root / "etc" / "crontab", True)]
    if (root / "etc" / "cron.d").is_dir():
        cron_files += [(p, True) for p in sorted((root / "etc" / "cron.d").iterdir()) if p.is_file()]
    for spool in ("var/spool/cron/crontabs", "var/spool/cron"):
        if (root / spool).is_dir():
            cron_files += [(p, False) for p in sorted((root / spool).iterdir()) if p.is_file()]
    for path, has_user in cron_files:
        if path.is_file() and (src := _read(path, root, c)) is not None:
            c.crontabs.append((src, has_user))

    for home, owner in _home_dirs(root):
        for hist in (".bash_history", ".zsh_history"):
            if (home / hist).is_file() and (src := _read(home / hist, root, c)) is not None:
                c.histories.append((src, owner))
        keys = home / ".ssh" / "authorized_keys"
        if keys.is_file() and (src := _read(keys, root, c)) is not None:
            c.authorized_keys.append((src, owner))
    return c
