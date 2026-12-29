"""Render one tool report as a Markdown summary.

Used by every scanning job to give each job a human-readable GitHub Actions
summary, independently of the final security gate.
"""
from __future__ import annotations

import argparse
import os
import sys

from reportlib import (
    Finding,
    load_codeql_sarif,
    load_dependency_check,
    load_eslint,
    load_gitleaks,
    load_osv,
    load_quality,
    load_ruff,
    load_semgrep,
    load_trufflehog,
    load_zap,
)

LOADERS = {
    "semgrep": ("Semgrep SAST", load_semgrep),
    "codeql": ("CodeQL", load_codeql_sarif),
    "gitleaks": ("Gitleaks", load_gitleaks),
    "trufflehog": ("TruffleHog", load_trufflehog),
    "eslint": ("ESLint", load_eslint),
    "ruff": ("Ruff", load_ruff),
    "osv": ("OSV-Scanner", load_osv),
    "dependency-check": ("OWASP Dependency-Check", load_dependency_check),
    "zap": ("OWASP ZAP", load_zap),
    "quality": ("Code Quality Analysis", load_quality),
}


def _detect_tool(path: str):
    lower = os.path.basename(path).lower()
    if "dependency-check" in lower:
        return "dependency-check"
    if "codeql" in lower:
        return "codeql"
    if "semgrep" in lower:
        return "semgrep"
    if "gitleaks" in lower:
        return "gitleaks"
    if "trufflehog" in lower:
        return "trufflehog"
    if "osv" in lower:
        return "osv"
    if "zap" in lower:
        return "zap"
    if "eslint" in lower:
        return "eslint"
    if "ruff" in lower:
        return "ruff"
    if "quality" in lower:
        return "quality"
    return None


def render(findings, title: str) -> str:
    from collections import Counter

    counts = Counter(f.severity for f in findings)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    lines = [f"## {title}", ""]
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in order:
        if counts.get(sev):
            lines.append(f"| {sev} | {counts[sev]} |")
    if not findings:
        lines.append("| - | 0 |")
    lines.append("")
    lines.append(f"**Total findings:** {len(findings)}")
    lines.append("")

    by_sev = sorted(findings, key=lambda f: (["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(f.severity) if f.severity in order else 5, f.path))
    shown = by_sev[:25]
    if shown:
        lines.append("<details><summary>Top findings</summary>")
        lines.append("")
        lines.append("| Severity | Rule | File:Line | Message |")
        lines.append("| --- | --- | --- | --- |")
        for f in shown:
            msg = (f.message or "")[:120].replace("|", "\\|")
            lines.append(f"| {f.severity} | {f.rule_id} | {f.path}:{f.line} | {msg} |")
        if len(findings) > 25:
            lines.append(f"\n_...and {len(findings) - 25} more_")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize a single tool report")
    parser.add_argument("report_path")
    parser.add_argument("--no-github-summary", action="store_true")
    args = parser.parse_args()

    path = args.report_path
    if not os.path.exists(path):
        print(f"::warning::report not found: {path}")
        return 0

    tool = _detect_tool(path)
    if tool is None:
        print(f"::warning::cannot determine tool for {path}")
        return 0

    title, loader = LOADERS[tool]
    try:
        findings = loader(path)
    except Exception as exc:  # noqa: BLE001
        print(f"::warning::failed to parse {path}: {exc}")
        return 0

    markdown = render(findings, title)
    print(markdown)

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file and not args.no_github_summary:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
