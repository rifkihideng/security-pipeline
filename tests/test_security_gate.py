"""Unit tests for the security gate policy (scripts/security_gate.py)."""
import json
import os
import unittest

import reportlib
import security_gate
from helpers import make_temp


class TestVerdictBySeverity(unittest.TestCase):
    def make_finding(self, tool, rule_id, severity):
        return reportlib.Finding(tool=tool, rule_id=rule_id, severity=severity,
                                 path="x", line=1, message="m")

    def verdict(self, findings):
        config = {"fail_on": ["CRITICAL", "HIGH"], "warn_on": ["MEDIUM"]}
        summary = security_gate.build_summary(findings, [], [], config)
        return summary["verdict"]

    def test_critical_fails(self):
        self.assertEqual(self.verdict([self.make_finding("t", "r", "CRITICAL")]), "FAIL")

    def test_high_fails(self):
        self.assertEqual(self.verdict([self.make_finding("t", "r", "HIGH")]), "FAIL")

    def test_medium_only_warns(self):
        self.assertEqual(self.verdict([self.make_finding("t", "r", "MEDIUM")]), "WARN")

    def test_low_and_info_pass(self):
        findings = [
            self.make_finding("t", "r", "LOW"),
            self.make_finding("t", "r", "INFO"),
        ]
        self.assertEqual(self.verdict(findings), "PASS")


class TestAllowlist(unittest.TestCase):
    def test_medium_suppressed(self):
        finding = reportlib.Finding(tool="semgrep", rule_id="js-weak-crypto",
                                    severity="MEDIUM", path="legacy/a.js", line=1, message="m")
        allowlist = [{"tool": "semgrep", "rule_id": "js-weak-crypto",
                      "path": "*", "reason": "accepted", "expires": "2099-01-01"}]
        active, suppressed, refused = security_gate.apply_allowlist([finding], allowlist)
        self.assertEqual(len(active), 0)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(len(refused), 0)

    def test_high_refused(self):
        finding = reportlib.Finding(tool="semgrep", rule_id="js-command-injection",
                                    severity="HIGH", path="a.js", line=1, message="m")
        allowlist = [{"tool": "semgrep", "rule_id": "js-command-injection",
                      "path": "*", "reason": "never hide this", "expires": "2099-01-01"}]
        active, suppressed, refused = security_gate.apply_allowlist([finding], allowlist)
        self.assertEqual(len(active), 1)  # stays active -> still fails gate
        self.assertEqual(len(suppressed), 0)
        self.assertEqual(len(refused), 1)

    def test_expired_entry_not_applied(self):
        finding = reportlib.Finding(tool="semgrep", rule_id="js-weak-crypto",
                                    severity="MEDIUM", path="a.js", line=1, message="m")
        allowlist = [{"tool": "semgrep", "rule_id": "js-weak-crypto",
                      "path": "*", "reason": "old", "expires": "2020-01-01"}]
        active, _, _ = security_gate.apply_allowlist([finding], allowlist)
        self.assertEqual(len(active), 1)


class TestRequiredReports(unittest.TestCase):
    def test_missing_report_adds_high_finding(self):
        tmp = make_temp({"semgrep.json": json.dumps({"results": []})})
        findings = reportlib.discover(tmp)
        findings = security_gate.enforce_required_reports(
            findings, "semgrep,codeql", tmp
        )
        missing = [f for f in findings if f.rule_id == "missing-report:codeql"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].severity, "HIGH")
        # semgrep was present, so no missing-report for it
        self.assertFalse(any(f.rule_id == "missing-report:semgrep" for f in findings))

    def test_parse_error_escalated_when_required(self):
        tmp = make_temp({"semgrep.json": "{ corrupt"})
        findings = reportlib.discover(tmp)
        findings = security_gate.enforce_required_reports(findings, "semgrep", tmp)
        escalated = [f for f in findings if f.rule_id == "report-parse-error:semgrep.json"]
        self.assertEqual(len(escalated), 1)
        self.assertEqual(escalated[0].severity, "HIGH")

    def test_zap_full_scan_report_satisfies_requirement(self):
        tmp = make_temp({
            "zap-full-scan.json": json.dumps({"site": []}),
        })
        findings = reportlib.discover(tmp)
        findings = security_gate.enforce_required_reports(findings, "zap", tmp)
        self.assertFalse(any(f.rule_id == "missing-report:zap" for f in findings))

    def test_zap_missing_both_reports_fails_closed(self):
        tmp = make_temp({"unrelated.txt": "x"})
        findings = reportlib.discover(tmp)
        findings = security_gate.enforce_required_reports(findings, "zap", tmp)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "missing-report:zap")
        self.assertEqual(findings[0].severity, "HIGH")

    def test_empty_reports_dir_fails_closed(self):
        tmp = make_temp({"unrelated.txt": "x"})
        findings = reportlib.discover(tmp)
        findings = security_gate.enforce_required_reports(
            findings, "semgrep,gitleaks,osv,dependency-check,quality", tmp
        )
        self.assertEqual(len(findings), 5)
        self.assertTrue(all(f.severity == "HIGH" for f in findings))


class TestSummaryCounts(unittest.TestCase):
    def test_counts_and_by_tool(self):
        findings = [
            reportlib.Finding(tool="semgrep", rule_id="a", severity="HIGH",
                              path="x", line=1, message="m"),
            reportlib.Finding(tool="semgrep", rule_id="b", severity="HIGH",
                              path="x", line=2, message="m"),
            reportlib.Finding(tool="zap", rule_id="c", severity="MEDIUM",
                              path="x", line=3, message="m"),
        ]
        summary = security_gate.build_summary(
            findings, [], [], {"fail_on": ["CRITICAL", "HIGH"], "warn_on": ["MEDIUM"]}
        )
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["counts"]["HIGH"], 2)
        self.assertEqual(summary["counts"]["MEDIUM"], 1)
        self.assertEqual(summary["by_tool"], {"semgrep": 2, "zap": 1})


if __name__ == "__main__":
    unittest.main()
