"""Error-handling tests: a scanner failure must never look like a clean scan.

Covers:
  * empty/missing reports -> gate fails closed (missing-report HIGH findings)
  * corrupt report -> parse-error escalated to HIGH
  * partial scan (some reports present, some missing) -> gate fails
  * scanner exit-code distinction (findings=1 tolerated, error=2 fails)
"""
import json
import os
import subprocess
import sys
import unittest

from helpers import SCRIPTS, make_temp, run, which  # noqa: E402 - inserts scripts/ into sys.path

import reportlib
import security_gate


class TestGateFailClosed(unittest.TestCase):
    def test_no_reports_fails(self):
        tmp = make_temp({"x.txt": "nothing"})
        rc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "security_gate.py"),
             "--reports-dir", tmp,
             "--config", os.path.join(SCRIPTS, "..", "configs", "gate", "security-gate.json"),
             "--require", "semgrep,gitleaks"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(rc.returncode, 1, rc.stdout)
        self.assertIn("missing-report", rc.stdout)

    def test_partial_scan_fails(self):
        tmp = make_temp({"semgrep.json": json.dumps({"results": []})})
        rc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "security_gate.py"),
             "--reports-dir", tmp,
             "--config", os.path.join(SCRIPTS, "..", "configs", "gate", "security-gate.json"),
             "--require", "semgrep,codeql,osv"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(rc.returncode, 1)
        self.assertIn("missing-report:codeql", rc.stdout)
        self.assertIn("missing-report:osv", rc.stdout)

    def test_corrupt_required_report_fails(self):
        tmp = make_temp({"semgrep.json": "{ broken json"})
        rc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "security_gate.py"),
             "--reports-dir", tmp,
             "--config", os.path.join(SCRIPTS, "..", "configs", "gate", "security-gate.json"),
             "--require", "semgrep"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(rc.returncode, 1)
        self.assertIn("report-parse-error", rc.stdout)


class TestScannerExitCodeDistinction(unittest.TestCase):
    """Prove that 'findings' exit codes differ from 'scanner error' exit codes,
    which is what the workflow uses to fail only on real errors."""

    def test_semgrep_findings_vs_error(self):
        if which("semgrep") is None:
            raise unittest.SkipTest("semgrep not installed")
        tmp = make_temp({
            "bad.yml": "rules: [not-valid",
        })
        # Invalid config -> semgrep exits >= 2 (scanner error), never 0/1.
        proc = run(["semgrep", "scan", "--config",
                    os.path.join(tmp, "bad.yml"),
                    "--metrics=off", "--disable-version-check", tmp])
        self.assertGreaterEqual(proc.returncode, 2,
                                "invalid config must not look like findings")


if __name__ == "__main__":
    unittest.main()
