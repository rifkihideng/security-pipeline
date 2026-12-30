"""Unit tests for the report-normalization layer (scripts/reportlib.py)."""
import json
import os
import unittest

from helpers import make_temp  # noqa: E402 - inserts scripts/ into sys.path

import reportlib


class TestNormalizeSeverity(unittest.TestCase):
    def test_mappings(self):
        cases = {
            "CRITICAL": "CRITICAL",
            "CRIT": "CRITICAL",
            "HIGH": "HIGH",
            "ERROR": "HIGH",
            "MEDIUM": "MEDIUM",
            "MODERATE": "MEDIUM",
            "WARNING": "MEDIUM",
            "LOW": "LOW",
            "MINOR": "LOW",
            "INFO": "INFO",
            "INFORMATIONAL": "INFO",
            "weird-value": "LOW",
        }
        for raw, expected in cases.items():
            self.assertEqual(reportlib.normalize_severity(raw), expected, raw)


class TestCvss(unittest.TestCase):
    def test_cvss31_critical(self):
        score = reportlib.cvss31_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
        self.assertAlmostEqual(score, 9.8, places=1)

    def test_cvss31_low(self):
        score = reportlib.cvss31_base_score(
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"
        )
        self.assertIsNotNone(score)
        self.assertLess(score, 4.0)

    def test_invalid_vector(self):
        self.assertIsNone(reportlib.cvss31_base_score("not-a-vector"))

    def test_severity_from_cvss(self):
        self.assertEqual(
            reportlib.severity_from_cvss(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            ),
            "CRITICAL",
        )
        self.assertEqual(
            reportlib.severity_from_cvss(
                "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"
            ),
            "LOW",
        )


class TestLoaders(unittest.TestCase):
    def test_semgrep(self):
        tmp = make_temp({
            "semgrep.json": json.dumps({
                "results": [
                    {
                        "check_id": "js-command-injection",
                        "path": "a.js",
                        "start": {"line": 42},
                        "extra": {
                            "message": "cmd injection",
                            "severity": "ERROR",
                            "metadata": {"cwe": "CWE-78"},
                        },
                    }
                ]
            })
        })
        findings = reportlib.load_semgrep(os.path.join(tmp, "semgrep.json"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].line, 42)
        self.assertEqual(findings[0].meta.get("cwe"), "CWE-78")

    def test_gitleaks(self):
        tmp = make_temp({
            "gitleaks.json": json.dumps([
                {
                    "RuleID": "aws-access-key",
                    "File": "secrets.txt",
                    "StartLine": 7,
                    "Description": "AWS access key",
                    "Entropy": 4.1,
                    "Fingerprint": "abc123",
                    "Commit": "deadbeef",
                }
            ])
        })
        findings = reportlib.load_gitleaks(os.path.join(tmp, "gitleaks.json"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_trufflehog_verified_vs_unverified(self):
        tmp = make_temp({
            "trufflehog.json": (
                '{"DetectorName":"AWS","Verified":true,"Raw":"redacted",'
                '"SourceMetadata":{"Data":{"Git":{"file":"a.js","line":"3","commit":"x"}}}}\n'
                '{"DetectorName":"GitHub","Verified":false,"Raw":"redacted",'
                '"SourceMetadata":{"Data":{"Git":{"file":"b.js","line":"9","commit":"y"}}}}\n'
            )
        })
        findings = reportlib.load_trufflehog(os.path.join(tmp, "trufflehog.json"))
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, "HIGH")   # verified
        self.assertEqual(findings[1].severity, "MEDIUM")  # unverified

    def test_osv_cve_fixed_severity(self):
        tmp = make_temp({
            "osv-scanner.json": json.dumps({
                "results": [{
                    "source": {"path": "requirements.txt"},
                    "packages": [{
                        "package": {"name": "requests", "version": "2.20.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [{
                            "id": "GHSA-xxxx",
                            "aliases": ["CVE-2018-18074"],
                            "summary": "SSRF",
                            "database_specific": {"severity": "HIGH"},
                            "affected": [{"ranges": [{"events": [{"fixed": "2.21.0"}]}]}],
                        }],
                    }],
                }]
            })
        })
        findings = reportlib.load_osv(os.path.join(tmp, "osv-scanner.json"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].meta["cve"], "CVE-2018-18074")
        self.assertEqual(findings[0].meta["fixed_version"], "2.21.0")
        self.assertEqual(findings[0].meta["package"], "requests")

    def test_dependency_check(self):
        tmp = make_temp({
            "dependency-check-report.json": json.dumps({
                "dependencies": [{
                    "fileName": "lodash-4.17.15",
                    "vulnerabilities": [{
                        "name": "CVE-2021-23337",
                        "severity": "HIGH",
                        "cvssv3": {"baseScore": 7.5},
                        "description": "prototype pollution",
                    }],
                }]
            })
        })
        findings = reportlib.load_dependency_check(
            os.path.join(tmp, "dependency-check-report.json")
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "CVE-2021-23337")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(findings[0].meta["cvss"], 7.5)

    def test_zap_riskcode(self):
        # ZAP emits riskcode as JSON strings, matching real zap-baseline output.
        tmp = make_temp({
            "zap-baseline.json": json.dumps({
                "site": [{
                    "alerts": [
                        {"pluginid": "10020", "name": "Missing X-Frame-Options",
                         "riskcode": "2", "count": "1", "instances": [{"uri": "http://t"}]},
                        {"pluginid": "10010", "name": "Cookie No HttpOnly",
                         "riskcode": "1", "count": "1", "instances": [{"uri": "http://t"}]},
                        {"pluginid": "40012", "name": "SQL Injection",
                         "riskcode": "3", "count": "1", "instances": [{"uri": "http://t"}]},
                    ]
                }]
            })
        })
        findings = reportlib.load_zap(os.path.join(tmp, "zap-baseline.json"))
        self.assertEqual([f.severity for f in findings], ["MEDIUM", "LOW", "HIGH"])

    def test_ruff_severity_map(self):
        tmp = make_temp({
            "ruff.json": json.dumps([
                {"code": "S608", "filename": "a.py", "location": {"row": 1}, "message": "sqli"},
                {"code": "S324", "filename": "a.py", "location": {"row": 2}, "message": "hash"},
                {"code": "F841", "filename": "a.py", "location": {"row": 3}, "message": "unused"},
            ])
        })
        findings = reportlib.load_ruff(os.path.join(tmp, "ruff.json"))
        self.assertEqual([f.severity for f in findings], ["HIGH", "MEDIUM", "LOW"])

    def test_codeql_sarif(self):
        tmp = make_temp({
            "codeql.sarif": json.dumps({
                "runs": [{
                    "tool": {"driver": {"name": "CodeQL", "rules": []},
                             "extensions": [{"name": "codeql/javascript-queries", "rules": [
                                 {"id": "js/xss", "properties": {"security-severity": "8.5", "tags": ["security"]}},
                                 {"id": "js/unused-variable", "properties": {"tags": ["correctness"]}},
                             ]}]},
                    "results": [
                        {"ruleId": "js/xss", "level": "error",
                         "message": {"text": "reflected xss"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "a.js"},
                             "region": {"startLine": 15},
                         }}]},
                        {"ruleId": "js/unused-variable", "level": "note",
                         "message": {"text": "unused variable"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "a.js"},
                             "region": {"startLine": 20},
                         }}]},
                    ],
                }]
            })
        })
        findings = reportlib.load_codeql_sarif(os.path.join(tmp, "codeql.sarif"))
        self.assertEqual(len(findings), 2)
        by_rule = {f.rule_id: f.severity for f in findings}
        self.assertEqual(by_rule["js/xss"], "HIGH")
        self.assertEqual(by_rule["js/unused-variable"], "INFO")
        self.assertEqual(findings[0].line, 15)

    def test_parse_error_is_reported(self):
        tmp = make_temp({"semgrep.json": "{ this is not valid json"})
        findings = reportlib.discover(tmp)
        self.assertTrue(any(f.rule_id == "parse-error" for f in findings))


if __name__ == "__main__":
    unittest.main()
