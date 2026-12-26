"""File walking, rule matching, baseline handling and reporting."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .rules import DEFAULT_RULES, Rule, has_mixed_classes, is_placeholder, redact, shannon_entropy

DEFAULT_EXCLUDES: Tuple[str, ...] = (
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "Thumbs.db",
    ".DS_Store",
)

MAX_FILE_SIZE = 2 * 1024 * 1024
DEFAULT_MIN_ENTROPY = 3.8
ErrorCallback = Optional[Callable[[str], None]]

_SIZE_UNITS = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "M": 1024**2,
    "MB": 1024**2,
    "G": 1024**3,
    "GB": 1024**3,
}
_SIZE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(B|K|KB|M|MB|G|GB)?$", re.IGNORECASE)


def parse_size(text: str) -> int:
    """Parse a human-readable size such as ``2MB`` or ``512K``."""
    match = _SIZE_RE.fullmatch(text.strip().replace(" ", ""))
    if not match:
        raise ValueError(f"Invalid size: {text!r} (examples: 512, 10K, 2MB)")
    amount, unit = match.groups()
    return int(float(amount) * _SIZE_UNITS[(unit or "B").upper()])


def format_size(size: int) -> str:
    """Format a byte count using binary (1024-based) units."""
    if size < 1024:
        return f"{size} B"
    value = float(size)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024:
            return f"{value:.1f} {unit}"
    return f"{value:.1f} TiB"


@dataclass(frozen=True)
class Finding:
    """A single potential secret detected in a file."""

    path: Path
    display_path: str
    line: int
    rule_id: str
    severity: str
    redacted: str
    fingerprint: str


@dataclass
class ScanResult:
    """Aggregated result of a scan."""

    findings: List[Finding] = field(default_factory=list)
    scanned_files: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0
    suppressed: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    def to_dict(self) -> dict:
        return {
            "summary": {
                "scanned_files": self.scanned_files,
                "skipped_binary": self.skipped_binary,
                "skipped_large": self.skipped_large,
                "findings": len(self.findings),
                "high": self.high_count,
                "medium": self.medium_count,
                "suppressed_baseline": self.suppressed,
                "errors": len(self.errors),
            },
            "findings": [
                {
                    "file": f.display_path,
                    "line": f.line,
                    "rule": f.rule_id,
                    "severity": f.severity,
                    "redacted": f.redacted,
                    "fingerprint": f.fingerprint,
                }
                for f in self.findings
            ],
            "error_messages": list(self.errors),
        }


def _matches_exclude(path: Path, root: Path, patterns: Sequence[str]) -> bool:
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    parts = rel.parts
    rel_posix = rel.as_posix()
    for pattern in patterns:
        if fnmatch.fnmatchcase(path.name, pattern):
            return True
        if any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
        if fnmatch.fnmatchcase(rel_posix, pattern):
            return True
    return False


def iter_files(
    roots: Iterable[Path | str],
    *,
    excludes: Sequence[str] = DEFAULT_EXCLUDES,
    skip_hidden: bool = False,
    follow_symlinks: bool = False,
    on_error: ErrorCallback = None,
) -> Iterator[Tuple[Path, Path]]:
    """Yield ``(path, root)`` pairs for regular files under *roots*."""
    visited_dirs = set()
    for root_arg in roots:
        root = Path(root_arg)
        try:
            root_stat = os.stat(root)
        except OSError as exc:
            if on_error:
                on_error(f"{root}: {exc.strerror or exc}")
            continue

        if stat.S_ISDIR(root_stat.st_mode):
            visited_dirs.add((root_stat.st_dev, root_stat.st_ino))
            stack = [root]
        elif stat.S_ISREG(root_stat.st_mode):
            if not _matches_exclude(root, root, excludes):
                yield root, root
            continue
        else:
            if on_error:
                on_error(f"{root}: not a directory or regular file")
            continue

        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as iterator:
                    entries = list(iterator)
            except OSError as exc:
                if on_error:
                    on_error(f"{current}: {exc.strerror or exc}")
                continue

            for entry in entries:
                path = Path(entry.path)
                if skip_hidden and entry.name.startswith("."):
                    continue
                if _matches_exclude(path, root, excludes):
                    continue
                try:
                    if entry.is_symlink() and not follow_symlinks:
                        continue
                    entry_stat = os.stat(path, follow_symlinks=follow_symlinks)
                except OSError as exc:
                    if on_error:
                        on_error(f"{path}: {exc.strerror or exc}")
                    continue
                if stat.S_ISDIR(entry_stat.st_mode):
                    key = (entry_stat.st_dev, entry_stat.st_ino)
                    if key not in visited_dirs:
                        visited_dirs.add(key)
                        stack.append(path)
                elif stat.S_ISREG(entry_stat.st_mode):
                    yield path, root


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _fingerprint(display_path: str, rule_id: str, masked: str) -> str:
    payload = f"{display_path}\0{rule_id}\0{masked}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:16]


def scan_text(
    text: str,
    *,
    rules: Sequence[Rule] = DEFAULT_RULES,
    min_entropy: float = DEFAULT_MIN_ENTROPY,
) -> List[Tuple[int, str, str, str]]:
    """Return ``(line_number, rule_id, severity, redacted)`` matches in *text*."""
    matches: List[Tuple[int, str, str, str]] = []
    seen = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        for rule in rules:
            for match in rule.pattern.finditer(line):
                try:
                    value = match.group(rule.group)
                except IndexError:
                    continue
                if not value:
                    continue
                if is_placeholder(value):
                    continue
                if rule.requires_entropy:
                    if shannon_entropy(value) < min_entropy or not has_mixed_classes(value):
                        continue
                key = (line_no, rule.id, value)
                if key in seen:
                    continue
                seen.add(key)
                matches.append((line_no, rule.id, rule.severity, redact(value)))
    return matches


def _is_binary(head: bytes) -> bool:
    return b"\x00" in head


def _scan_paths(
    items: Iterable[Tuple[Path, Path]],
    result: ScanResult,
    *,
    rules: Sequence[Rule],
    min_entropy: float,
    max_file_size: int,
    baseline: Optional[Set[str]],
) -> None:
    for path, root in items:
        try:
            size = path.stat().st_size
        except OSError as exc:
            result.errors.append(f"{path}: {exc.strerror or exc}")
            continue
        if size > max_file_size:
            result.skipped_large += 1
            continue
        try:
            with open(path, "rb") as handle:
                head = handle.read(8192)
                if _is_binary(head):
                    result.skipped_binary += 1
                    continue
                rest = handle.read()
        except OSError as exc:
            result.errors.append(f"{path}: {exc.strerror or exc}")
            continue

        try:
            text = (head + rest).decode("utf-8", errors="replace")
        except LookupError:
            result.errors.append(f"{path}: unsupported text encoding")
            continue

        result.scanned_files += 1
        display = _display_path(path, root)
        for line_no, rule_id, severity, masked in scan_text(
            text, rules=rules, min_entropy=min_entropy
        ):
            fingerprint = _fingerprint(display, rule_id, masked)
            if baseline is not None and fingerprint in baseline:
                result.suppressed += 1
                continue
            result.findings.append(
                Finding(
                    path=path,
                    display_path=display,
                    line=line_no,
                    rule_id=rule_id,
                    severity=severity,
                    redacted=masked,
                    fingerprint=fingerprint,
                )
            )


def scan_files(
    roots: Iterable[Path | str],
    *,
    min_entropy: float = DEFAULT_MIN_ENTROPY,
    excludes: Sequence[str] = DEFAULT_EXCLUDES,
    skip_hidden: bool = False,
    follow_symlinks: bool = False,
    max_file_size: int = MAX_FILE_SIZE,
    rules: Sequence[Rule] = DEFAULT_RULES,
    baseline: Optional[Set[str]] = None,
) -> ScanResult:
    """Scan files under *roots* for potential secrets."""
    result = ScanResult()
    items = iter_files(
        roots,
        excludes=excludes,
        skip_hidden=skip_hidden,
        follow_symlinks=follow_symlinks,
        on_error=result.errors.append,
    )
    _scan_paths(
        items,
        result,
        rules=rules,
        min_entropy=min_entropy,
        max_file_size=max_file_size,
        baseline=baseline,
    )
    return result


def scan_git_tracked(
    root: Path | str,
    *,
    min_entropy: float = DEFAULT_MIN_ENTROPY,
    max_file_size: int = MAX_FILE_SIZE,
    rules: Sequence[Rule] = DEFAULT_RULES,
    baseline: Optional[Set[str]] = None,
) -> ScanResult:
    """Scan only files tracked by Git in *root* (respects .gitignore)."""
    root_path = Path(root)
    result = ScanResult()
    try:
        proc = subprocess.run(
            ["git", "-C", str(root_path), "ls-files", "-z"],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        result.errors.append(f"{root_path}: git ls-files failed: {exc}")
        return result

    items = [
        (root_path / raw.decode("utf-8", errors="surrogateescape"), root_path)
        for raw in proc.stdout.split(b"\0")
        if raw
    ]
    _scan_paths(
        items,
        result,
        rules=rules,
        min_entropy=min_entropy,
        max_file_size=max_file_size,
        baseline=baseline,
    )
    return result


def load_baseline(path: Path | str) -> Set[str]:
    """Load accepted fingerprints from a baseline JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise ValueError("Invalid baseline format: missing 'fingerprints' list")
    return {str(item) for item in data["fingerprints"]}


def write_baseline(path: Path | str, findings: Iterable[Finding]) -> None:
    """Write findings as a secret-free baseline of fingerprints."""
    payload = {
        "version": 1,
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    Path(path).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
