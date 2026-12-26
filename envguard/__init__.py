"""Fast, dependency-free secret and credential leak scanner."""

from .scanner import (
    DEFAULT_EXCLUDES,
    Finding,
    ScanResult,
    load_baseline,
    scan_files,
    scan_git_tracked,
    write_baseline,
)
from .rules import DEFAULT_RULES, Rule, list_rules, redact, shannon_entropy

__all__ = [
    "DEFAULT_EXCLUDES",
    "DEFAULT_RULES",
    "Finding",
    "Rule",
    "ScanResult",
    "list_rules",
    "load_baseline",
    "redact",
    "scan_files",
    "scan_git_tracked",
    "shannon_entropy",
    "write_baseline",
]

__version__ = "0.1.0"
