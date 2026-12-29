"""Tests for report validity (SARIF/JSON structure) and secret non-leakage."""
import json
import os
import subprocess
import sys
import unittest

from helpers import SCRIPTS, make_temp  # noqa: E402 - inserts scripts/ into sys.path

import reportlib


class TestRedactTrufflehog(unittest.TestCase):
    def test_raw_secret_removed(self):
        tmp = make_temp({
            "raw.jsonl": (
                '{"DetectorName":"AWS","Verified":true,'
                '"Raw":"AKIA0000000000000000","Redacted":"AKIA***REDACTED***"}\n'
            )
        })
        src = os.path.join(tmp, "raw.jsonl")
        dst = os.path.join(tmp, "clean.jsonl")
        rc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS, "redact_trufflehog.py"), src, dst],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(rc.returncode, 0)
        with open(dst, encoding="utf-8") as fh:
            content = fh.read()
        self.assertNotIn("AKIA0000000000000000", content)  # raw value gone
        self.assertIn("[REDACTED]", content)                # forced redacted marker
        self.assertNotIn('"Raw"', content)


class TestSummaryDoesNotLeakSecrets(unittest.TestCase):
    def test_render_never_prints_raw_secret(self):
        # A crafted report whose message contains a secret-like value must still
        # be rendered (it is a finding), but raw secrets from TruffleHog/Gitleaks
        # reports are never carried into messages in the first place.
        import summarize
        finding = reportlib.Finding(tool="gitleaks", rule_id="aws",
                                    severity="HIGH", path="x", line=1,
                                    message="AWS access key found")
        markdown = summarize.render([finding], "Gitleaks")
        self.assertIn("AWS access key found", markdown)
        # The raw value must never be part of the message the loader produces.
        tmp = make_temp({
            "gitleaks.json": json.dumps([
                {"RuleID": "aws", "File": "x", "StartLine": 1,
                 "Description": "AWS access key found", "Entropy": 4.0}
            ])
        })
        findings = reportlib.load_gitleaks(os.path.join(tmp, "gitleaks.json"))
        self.assertNotIn("AKIA", findings[0].message)


class TestSarifStructure(unittest.TestCase):
    def test_minimal_sarif_parses(self):
        sarif = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {"driver": {"name": "CodeQL", "rules": [
                    {"id": "js/xss", "properties": {"security-severity": "8.5", "tags": ["security"]}},
                ]}},
                "results": [{
                    "ruleId": "js/xss",
                    "level": "error",
                    "message": {"text": "xss"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "a.js"},
                        "region": {"startLine": 1},
                    }}],
                }],
            }],
        }
        tmp = make_temp({"codeql.sarif": json.dumps(sarif)})
        findings = reportlib.load_codeql_sarif(os.path.join(tmp, "codeql.sarif"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "js/xss")


class TestSecuritySummaryJson(unittest.TestCase):
    def test_summary_json_keys(self):
        import security_gate
        tmp = make_temp({"semgrep.json": json.dumps({"results": []})})
        findings = reportlib.discover(tmp)
        summary = security_gate.build_summary(
            findings, [], [], {"fail_on": ["CRITICAL", "HIGH"], "warn_on": ["MEDIUM"]}
        )
        for key in ("verdict", "total", "counts", "by_tool", "findings"):
            self.assertIn(key, summary)
        self.assertEqual(summary["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
