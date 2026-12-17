"""Unit and integration tests for agentaudit and the Pro Pack."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

OSS_DIR = Path(__file__).resolve().parents[1]
PRO_DIR = OSS_DIR.parent / "pro-pack"
CLI_PATH = OSS_DIR / "agentaudit.py"
PRO_RULES_PATH = PRO_DIR / "rules" / "pro-rules.json"
HTML_RENDERER_PATH = PRO_DIR / "scripts" / "render_html_report.py"
CLEAN_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "clean"
MALICIOUS_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "malicious"

sys.path.insert(0, str(OSS_DIR))
import agentaudit  # noqa: E402


class AgentAuditTests(unittest.TestCase):
    def test_clean_fixture_passes_with_pro_rules(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(CLI_PATH),
                "scan",
                str(CLEAN_FIXTURE),
                "--rules",
                str(PRO_RULES_PATH),
                "--format",
                "json",
                "--fail-on",
                "low",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["summary"]["findings_count"], 0)
        self.assertEqual(data["summary"]["files_scanned"], 2)

    def test_malicious_fixture_triggers_core_and_redacts_secrets(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(CLI_PATH),
                "scan",
                str(MALICIOUS_FIXTURE),
                "--max-file-tokens",
                "50",
                "--format",
                "json",
                "--fail-on",
                "high",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        rule_ids = {f["rule_id"] for f in data["findings"]}
        for expected in ("PI001", "PI003", "PI004", "PI005", "SEC006", "MCP001", "MCP002", "BLOAT001"):
            self.assertIn(expected, rule_ids, f"Missing {expected} in {rule_ids}")

        # Full synthetic secret must never appear unredacted in output
        self.assertNotIn("TestFixtureFakeBearerToken1234567890", proc.stdout)

    def test_secret_detection_and_redaction_dynamic(self) -> None:
        fake_openai = "sk-" + "TestFixtureFakeOpenAIKey1234567890abcdef"
        fake_slack = "xoxb-" + "1234567890-1234567890-TestFakeSlackToken"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "AGENTS.md").write_text(
                f"k1={fake_openai}\nk2={fake_slack}\n",
                encoding="utf-8",
            )
            findings, _, _ = agentaudit.scan_path(
                tmp_path, agentaudit.compile_builtin_rules(), 2000, 8000
            )
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("SEC002", rule_ids)
            self.assertIn("SEC005", rule_ids)
            for f in findings:
                self.assertNotIn(fake_openai, f.snippet)
                self.assertNotIn(fake_slack, f.snippet)

    def test_invisible_unicode_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "AGENTS.md").write_text("Normal\u200bText", encoding="utf-8")
            findings, _, _ = agentaudit.scan_path(
                tmp_path, agentaudit.compile_builtin_rules(), 2000, 8000
            )
            self.assertTrue(any(f.rule_id == "PI002" for f in findings))

    def test_sarif_output_is_valid_2_1_0(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(CLI_PATH),
                "scan",
                str(MALICIOUS_FIXTURE),
                "--format",
                "sarif",
                "--fail-on",
                "none",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sarif = json.loads(proc.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_pro_rules_all_35_compile_and_trigger(self) -> None:
        raw = json.loads(PRO_RULES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(raw), 35)
        rules = agentaudit.load_custom_rules([str(PRO_RULES_PATH)])
        self.assertEqual(len(rules), 35)

        proc = subprocess.run(
            [
                sys.executable,
                str(CLI_PATH),
                "scan",
                str(MALICIOUS_FIXTURE),
                "--rules",
                str(PRO_RULES_PATH),
                "--format",
                "json",
                "--fail-on",
                "high",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        rule_ids = {f["rule_id"] for f in data["findings"]}
        for expected in ("PRO001", "PRO002", "PRO012", "PRO016"):
            self.assertIn(expected, rule_ids, f"Missing {expected} in {rule_ids}")

    def test_html_report_renderer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            json_out = tmp_path / "audit.json"
            html_out = tmp_path / "report.html"

            scan_proc = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "scan",
                    str(MALICIOUS_FIXTURE),
                    "--rules",
                    str(PRO_RULES_PATH),
                    "--format",
                    "json",
                    "--fail-on",
                    "none",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            json_out.write_text(scan_proc.stdout, encoding="utf-8")

            render_proc = subprocess.run(
                [
                    sys.executable,
                    str(HTML_RENDERER_PATH),
                    "--input",
                    str(json_out),
                    "--output",
                    str(html_out),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Wrote HTML report", render_proc.stdout)
            rendered = html_out.read_text(encoding="utf-8")
            self.assertIn("agentaudit Security &amp; Context Report", rendered)
            self.assertIn("PRO001", rendered)


if __name__ == "__main__":
    unittest.main()
