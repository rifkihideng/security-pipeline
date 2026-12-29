"""Integration tests: each scanner must actually detect its target weakness.

These tests exercise the real tools against intentionally vulnerable fixtures
(copied into a temp dir so repo-level ignore files do not interfere). Tools that
are not installed are skipped — the CI self-test workflow installs them all.

This suite is the concrete answer to "false negative" testing: for every
fixture vulnerability there is an assertion that the scanner reports it, and for
every safe fixture an assertion that it is NOT reported (false positive check).
"""
import json
import os
import shutil
import sys
import unittest

from helpers import (
    REPO_ROOT,
    SCRIPTS,
    fixture,
    make_temp,
    run,
    which,
)


def copy_tree(src, dst):
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


class TestSemgrepDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if which("semgrep") is None and not shutil.which("semgrep.exe"):
            raise unittest.SkipTest("semgrep not installed")

    def _scan(self, rel_fixture):
        tmp = make_temp({})
        target = os.path.join(tmp, os.path.basename(rel_fixture))
        shutil.copyfile(fixture(rel_fixture), target)
        out = os.path.join(tmp, "out.json")
        proc = run([
            "semgrep", "scan",
            "--config", os.path.join(REPO_ROOT, ".semgrep", "rules"),
            "--json", "--output", out,
            "--metrics=off", "--disable-version-check",
            target,
        ])
        self.assertLess(proc.returncode, 2, f"semgrep crashed: {proc.stderr}")
        with open(out, encoding="utf-8") as fh:
            return {r["check_id"] for r in json.load(fh)["results"]}

    @staticmethod
    def has_rule(ids, suffix):
        # semgrep prefixes rule ids with the config directory stem.
        return any(cid.endswith(suffix) for cid in ids)

    def test_js_detects_sqli_xss_cmd(self):
        ids = self._scan("js/insecure.js")
        for expected in ("js-sql-injection", "js-xss-reflected", "js-command-injection",
                         "js-weak-crypto", "js-hardcoded-secret"):
            self.assertTrue(self.has_rule(ids, expected),
                            f"{expected} not detected in insecure.js: {ids}")

    def test_js_safe_has_no_false_positives(self):
        ids = self._scan("js/safe.js")
        self.assertFalse(self.has_rule(ids, "js-sql-injection"))
        self.assertFalse(self.has_rule(ids, "js-xss-reflected"))
        self.assertFalse(self.has_rule(ids, "js-command-injection"))

    def test_py_detects_sqli_xss_cmd(self):
        ids = self._scan("py/insecure.py")
        for expected in ("py-sql-injection", "py-xss-reflected", "py-command-injection",
                         "py-path-traversal", "py-insecure-deserialization",
                         "py-weak-crypto", "py-hardcoded-secret"):
            self.assertTrue(self.has_rule(ids, expected),
                            f"{expected} not detected in insecure.py: {ids}")

    def test_py_safe_has_no_false_positives(self):
        ids = self._scan("py/safe.py")
        self.assertFalse(self.has_rule(ids, "py-sql-injection"))
        self.assertFalse(self.has_rule(ids, "py-command-injection"))
        self.assertFalse(self.has_rule(ids, "py-xss-reflected"))


class TestRuffDetection(unittest.TestCase):
    def test_py_detects_sqli_and_cmd(self):
        if which("ruff") is None:
            raise unittest.SkipTest("ruff not installed")
        tmp = make_temp({})
        target = os.path.join(tmp, "insecure.py")
        shutil.copyfile(fixture("py/insecure.py"), target)
        out = os.path.join(tmp, "ruff.json")
        proc = run([
            "ruff", "check", target,
            "--config", os.path.join(REPO_ROOT, "ruff.toml"),
            "--output-format", "json", "--exit-zero", "--output-file", out,
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as fh:
            codes = {f["code"] for f in json.load(fh)}
        for expected in ("S608", "S605", "S602", "S301", "S105"):
            self.assertIn(expected, codes, f"{expected} not detected by ruff")


class TestEslintDetection(unittest.TestCase):
    def test_js_detects_security_rules(self):
        npx = which("npx") or which("npx.cmd")
        if npx is None:
            raise unittest.SkipTest("node/npx not installed")
        if not os.path.isdir(os.path.join(REPO_ROOT, "node_modules", "eslint")):
            raise unittest.SkipTest("eslint not installed (run `npm ci`)")

        # ESLint flat config refuses to lint files outside the config's base
        # path, so create a temp workspace *inside* the repo so that plugin
        # imports resolve and the fixture is within the base path.
        tmp = os.path.join(REPO_ROOT, ".tmp-eslint-test")
        os.makedirs(tmp, exist_ok=True)
        try:
            config = os.path.join(tmp, "eslint.config.mjs")
            with open(config, "w", encoding="utf-8") as fh:
                fh.write(
                    "import security from 'eslint-plugin-security';\n"
                    "export default [\n"
                    "  {\n"
                    "    files: ['**/*.js'],\n"
                    "    languageOptions: { globals: { require: 'readonly', "
                    "module: 'readonly', process: 'readonly', console: 'readonly' } },\n"
                    "  },\n"
                    "  security.configs.recommended,\n"
                    "  { rules: { 'no-eval': 'error' } },\n"
                    "];\n"
                )
            target = os.path.join(tmp, "insecure.js")
            shutil.copyfile(fixture("js/insecure.js"), target)
            out = os.path.join(tmp, "eslint.json")
            proc = run([
                npx, "eslint", tmp,
                "--config", config,
                "-f", "json", "-o", out,
            ], cwd=REPO_ROOT)
            self.assertLess(proc.returncode, 2, f"eslint crashed: {proc.stderr}")
            with open(out, encoding="utf-8") as fh:
                rules = {m.get("ruleId") for f in json.load(fh) for m in f.get("messages", [])}
            self.assertTrue(any(r and r.startswith("security/") for r in rules), rules)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestGitleaksDetection(unittest.TestCase):
    def test_dummy_secret_detected(self):
        if which("gitleaks") is None and which("gitleaks.exe") is None:
            raise unittest.SkipTest("gitleaks not installed")
        tmp = make_temp({})
        target = os.path.join(tmp, "dummy-secrets.txt")
        shutil.copyfile(fixture("secrets/dummy-secrets.txt"), target)
        out = os.path.join(tmp, "gitleaks.json")
        proc = run([
            "gitleaks", "detect",
            "--source", tmp, "--no-git", "--redact",
            "--config", os.path.join(REPO_ROOT, ".gitleaks.toml"),
            "--report-format", "json", "--report-path", out,
            "--exit-code", "0",
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as fh:
            findings = json.load(fh) or []
        self.assertGreater(len(findings), 0, "no dummy secrets detected")


class TestOsvScannerDetection(unittest.TestCase):
    def test_known_vulnerable_dependency(self):
        if which("osv-scanner") is None and which("osv-scanner.exe") is None:
            raise unittest.SkipTest("osv-scanner not installed")
        tmp = make_temp({
            "requirements.txt": "requests==2.20.0\nurllib3==1.24.1\n"
        })
        out = os.path.join(tmp, "osv.json")
        proc = run([
            "osv-scanner", "scan", "source", "--recursive",
            "--format", "json", "--output-file", out, tmp,
        ])
        if proc.returncode >= 2:
            raise unittest.SkipTest(f"osv-scanner unavailable/offline: {proc.stderr[:200]}")
        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)
        ids = set()
        for res in data.get("results", []):
            for pkg in res.get("packages", []):
                for vuln in pkg.get("vulnerabilities", []):
                    ids.add(vuln.get("id"))
        self.assertGreater(len(ids), 0, "no vulnerabilities reported for requests==2.20.0")


class TestQualityAnalysis(unittest.TestCase):
    def test_duplicate_code_detected(self):
        tmp = make_temp({})
        copy_tree(fixture("quality"), tmp)
        out = os.path.join(tmp, "quality.json")
        proc = run([
            sys.executable, os.path.join(SCRIPTS, "quality_analysis.py"),
            "--root", tmp, "--output", out,
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as fh:
            findings = json.load(fh)
        rules = {f["rule_id"] for f in findings}
        self.assertIn("duplicate-code", rules)
        self.assertIn("deep-nesting", rules)

    def test_long_function_detected(self):
        body = "\n".join(
            f"    value = value + {i}" for i in range(80)
        )
        tmp = make_temp({"long.py": f"def long_function(value):\n{body}\n    return value\n"})
        out = os.path.join(tmp, "quality.json")
        proc = run([
            sys.executable, os.path.join(SCRIPTS, "quality_analysis.py"),
            "--root", tmp, "--output", out,
            "--max-function-lines", "40",
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as fh:
            rules = {f["rule_id"] for f in json.load(fh)}
        self.assertIn("function-too-long", rules)


if __name__ == "__main__":
    unittest.main()
