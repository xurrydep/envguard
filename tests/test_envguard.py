"""Unit and end-to-end tests for envguard (stdlib only)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envguard.cli import main
from envguard.rules import is_placeholder, redact, shannon_entropy
from envguard.scanner import (
    load_baseline,
    parse_size,
    scan_files,
    scan_git_tracked,
    scan_text,
    write_baseline,
)

# Constructed from deterministic dummy material; never a real credential.
DUMMY_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
DUMMY_GH = "ghp_" + "AbCdEf" * 6
DUMMY_GENERIC = "aB3$dE5@fG7+hI9%jK1"


class EnvguardTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative: str, content: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_entropy_and_redaction(self) -> None:
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy(DUMMY_GENERIC), 4.0)
        self.assertTrue(is_placeholder("changeme"))
        self.assertTrue(is_placeholder("${API_KEY}"))
        self.assertFalse(is_placeholder(DUMMY_GENERIC))
        masked = redact(DUMMY_AWS)
        self.assertNotIn(DUMMY_AWS, masked)
        self.assertTrue(masked.startswith("AKIA"))
        self.assertTrue(masked.endswith("MNOP"))

    def test_parse_size(self) -> None:
        self.assertEqual(parse_size("512"), 512)
        self.assertEqual(parse_size("2MB"), 2 * 1024**2)
        with self.assertRaises(ValueError):
            parse_size("nope")

    def test_scan_text_rules_and_placeholders(self) -> None:
        text = "\n".join(
            [
                f"AWS_ACCESS_KEY_ID = {DUMMY_AWS}",
                f"token = {DUMMY_GH}",
                f"API_KEY = '{DUMMY_GENERIC}'",
                "API_KEY = changeme",
                "TOKEN = ${MY_TOKEN}",
                "password = lowercasepassword",
            ]
        )
        matches = scan_text(text)
        rule_ids = {m[1] for m in matches}
        self.assertIn("aws-access-key-id", rule_ids)
        self.assertIn("github-token", rule_ids)
        self.assertIn("generic-secret", rule_ids)
        self.assertEqual(len(matches), 3)

    def test_scan_files_finds_and_redacts(self) -> None:
        self.write("config.env", f"AWS_ACCESS_KEY_ID={DUMMY_AWS}\n")
        self.write("safe.txt", "just ordinary text\n")
        self.write("binary.dat", b"\x00\x01\x02" + DUMMY_GH.encode())

        result = scan_files([self.root])
        self.assertEqual(result.errors, [])
        self.assertEqual(result.scanned_files, 2)
        self.assertEqual(result.skipped_binary, 1)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "aws-access-key-id")
        self.assertEqual(result.findings[0].line, 1)
        self.assertNotIn(DUMMY_AWS, json.dumps(result.to_dict()))

    def test_excludes_and_max_file_size(self) -> None:
        self.write("app/.env", f"TOKEN={DUMMY_GH}\n")
        result = scan_files([self.root], excludes=(".env",))
        self.assertEqual(result.findings, [])
        result = scan_files([self.root], max_file_size=1)
        self.assertEqual(result.skipped_large, 1)
        self.assertEqual(result.findings, [])

    def test_baseline_suppresses_known_findings(self) -> None:
        self.write("secrets.env", f"API_KEY = '{DUMMY_GENERIC}'\n")
        first = scan_files([self.root])
        self.assertEqual(len(first.findings), 1)

        baseline_path = self.root / "baseline.json"
        write_baseline(baseline_path, first.findings)
        self.assertNotIn(DUMMY_GENERIC, baseline_path.read_text(encoding="utf-8"))

        second = scan_files([self.root], baseline=load_baseline(baseline_path))
        self.assertEqual(second.findings, [])
        self.assertEqual(second.suppressed, 1)

    def test_git_tracked_only(self) -> None:
        self.write("tracked.env", f"AWS_ACCESS_KEY_ID={DUMMY_AWS}\n")
        self.write("ignored.env", f"TOKEN={DUMMY_GH}\n")
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "tracked.env"], check=True)

        result = scan_git_tracked(self.root)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.scanned_files, 1)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].display_path, "tracked.env")

    def test_cli_json_and_fail_on(self) -> None:
        self.write("config.env", f"AWS_ACCESS_KEY_ID={DUMMY_AWS}\n")

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--json", str(self.root)])
        self.assertEqual(code, 1)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["summary"]["high"], 1)
        self.assertNotIn(DUMMY_AWS, stdout.getvalue())

        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--fail-on", "none", str(self.root)]), 0)
            self.assertEqual(main(["--fail-on", "high", str(self.root)]), 1)

    def test_cli_baseline_round_trip(self) -> None:
        self.write("config.env", f"AWS_ACCESS_KEY_ID={DUMMY_AWS}\n")
        baseline = self.root / "envguard-baseline.json"
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--write-baseline", str(baseline), str(self.root)]), 0)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--baseline", str(baseline), str(self.root)]), 0)

    def test_cli_list_rules(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(main(["--list-rules"]), 0)
        self.assertIn("aws-access-key-id", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
