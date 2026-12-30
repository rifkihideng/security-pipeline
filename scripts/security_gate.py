"""Security gate: aggregate every report, apply the allowlist, render the
consolidated dashboard, and decide pass/fail.

Policy (configs/gate/security-gate.json):
  * CRITICAL / HIGH  -> pipeline fails
  * MEDIUM           -> warning (can be switched to fail by editing config)
  * LOW / INFO       -> informational

The allowlist can only suppress MEDIUM and below. Attempting to suppress a
CRITICAL or HIGH finding is refused (logged and kept), so exclusions cannot be
used to hide genuinely dangerous vulnerabilities.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from collections import Counter
from datetime import date

from reportlib import Finding, SEVERITY_ORDER, discover, sort_by_severity

DEFAULT_CONFIG = "configs/gate/security-gate.json"

# Tool key -> report filename(s) that prove the scanner completed successfully.
# If a required scanner's report is missing, the gate FAILS: a scanner that
# crashed or timed out must never be treated as "no findings / safe".
REQUIRED_REPORTS = {
    "semgrep": ("semgrep.json",),
    "codeql": ("codeql.sarif",),
    "gitleaks": ("gitleaks.json",),
    "trufflehog": ("trufflehog.json",),
    "osv": ("osv-scanner.json",),
    "dependency-check": ("dependency-check-report.json",),
    "eslint": ("eslint.json",),
    "ruff": ("ruff.json",),
    "quality": ("quality.json",),
    # The baseline workflow writes zap-baseline.json; the active (full) scan
    # workflow writes zap-full-scan.json. Either file proves the ZAP scan
    # completed and produced a report.
    "zap": ("zap-baseline.json", "zap-full-scan.json"),
}


def _report_present(reports_dir: str, names) -> bool:
    if not reports_dir or not os.path.isdir(reports_dir):
        return False
    lowered = {n.lower() for n in names}
    for root, _dirs, files in os.walk(reports_dir):
        for filename in files:
            if filename.lower() in lowered:
                return True
    return False


def enforce_required_reports(findings, require: str, reports_dir: str):
    """Add a HIGH finding for every required scanner that produced no report,
    and escalate unparseable required reports to HIGH."""
    tools = [t.strip() for t in (require or "").split(",") if t.strip()]
    required_names = set()
    for tool in tools:
        names = REQUIRED_REPORTS.get(tool)
        if not names:
            continue
        required_names.update(n.lower() for n in names)
        if not _report_present(reports_dir, names):
            findings.append(Finding(
                tool="pipeline",
                rule_id=f"missing-report:{tool}",
                severity="HIGH",
                path="results/",
                line=1,
                message=(
                    f"Required scanner '{tool}' did not produce its report "
                    f"({', '.join(names)}). The scan is incomplete or the "
                    "scanner failed/timed out; the pipeline cannot be treated "
                    "as safe."
                ),
            ))
    for finding in findings:
        if finding.tool == "reportlib" and finding.rule_id == "parse-error":
            base = os.path.basename(finding.path).lower()
            if base in required_names:
                finding.severity = "HIGH"
                finding.rule_id = f"report-parse-error:{base}"
                finding.message = (
                    "Scanner report could not be parsed (corrupt/incomplete "
                    "output). Treat as a scanner failure: " + finding.message
                )
    return findings


def load_json(path, default):
    if not path or not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_allowlist(path):
    data = load_json(path, {"entries": []})
    if isinstance(data, dict):
        return data.get("entries", []) or []
    return data or []


def entry_matches(entry, finding: Finding) -> bool:
    tool = entry.get("tool") or "*"
    rule = entry.get("rule_id") or "*"
    path = entry.get("path") or "*"
    norm = finding.path.replace("\\", "/")
    return (
        fnmatch.fnmatch(finding.tool, tool)
        and fnmatch.fnmatch(finding.rule_id, rule)
        and (fnmatch.fnmatch(finding.path, path) or fnmatch.fnmatch(norm, path))
    )


def entry_expired(entry) -> bool:
    expires = entry.get("expires")
    if not expires:
        return False
    try:
        return date.today() > date.fromisoformat(str(expires))
    except ValueError:
        return False


def apply_allowlist(findings, allowlist):
    active, suppressed, refused = [], [], []
    for finding in findings:
        suppressed_flag = False
        for entry in allowlist:
            if not entry_matches(entry, finding):
                continue
            if entry_expired(entry):
                continue
            if finding.severity in ("HIGH", "CRITICAL"):
                refused.append((finding, entry))
                break
            suppressed.append(finding)
            suppressed_flag = True
            break
        if not suppressed_flag:
            active.append(finding)
    return active, suppressed, refused


def build_summary(active, suppressed, refused, config) -> dict:
    counts = Counter(f.severity for f in active)
    by_tool = Counter(f.tool for f in active)
    fail_on = set(config.get("fail_on", ["CRITICAL", "HIGH"]))
    warn_on = set(config.get("warn_on", ["MEDIUM"]))

    verdict = "PASS"
    if any(f.severity in fail_on for f in active):
        verdict = "FAIL"
    elif any(f.severity in warn_on for f in active):
        verdict = "WARN"

    top = sort_by_severity(active)[: int(config.get("max_findings_listed", 50))]
    return {
        "verdict": verdict,
        "total": len(active),
        "counts": {sev: counts.get(sev, 0) for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
        "by_tool": dict(sorted(by_tool.items())),
        "suppressed": len(suppressed),
        "refused_suppressions": [
            {"tool": f.tool, "rule_id": f.rule_id, "severity": f.severity,
             "path": f.path, "reason": e.get("reason", "")}
            for f, e in refused
        ],
        "findings": [
            {"tool": f.tool, "rule_id": f.rule_id, "severity": f.severity,
             "path": f.path, "line": f.line, "message": f.message, "meta": f.meta}
            for f in top
        ],
    }


def render_markdown(summary: dict) -> str:
    verdict = summary["verdict"]
    icon = {"PASS": ":white_check_mark:", "WARN": ":warning:", "FAIL": ":x:"}.get(verdict, "")
    lines = ["# Security Pipeline Summary", ""]
    lines.append(f"## Verdict: {icon} {verdict}")
    lines.append("")
    lines.append("| Severity | Count | Action |")
    lines.append("| --- | --- | --- |")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        lines.append(f"| {sev} | {summary['counts'][sev]} | "
                     f"{'FAIL' if sev in ('CRITICAL','HIGH') else 'WARN' if sev == 'MEDIUM' else 'INFO'} |")
    lines.append(f"| **Total** | **{summary['total']}** | |")
    lines.append("")
    lines.append(f"Suppressed by allowlist: {summary['suppressed']}")

    if summary["by_tool"]:
        lines.append("")
        lines.append("## Findings by tool")
        lines.append("")
        lines.append("| Tool | Findings |")
        lines.append("| --- | --- |")
        for tool, count in summary["by_tool"].items():
            lines.append(f"| {tool} | {count} |")

    if summary["refused_suppressions"]:
        lines.append("")
        lines.append("## :no_entry: Refused suppressions (HIGH/CRITICAL cannot be hidden)")
        lines.append("")
        lines.append("| Tool | Rule | Severity | Path |")
        lines.append("| --- | --- | --- | --- |")
        for item in summary["refused_suppressions"]:
            lines.append(f"| {item['tool']} | {item['rule_id']} | {item['severity']} | {item['path']} |")

    findings = summary["findings"]
    lines.append("")
    lines.append(f"## Findings ({len(findings)} shown)")
    lines.append("")
    if findings:
        lines.append("| Sev | Tool | Rule | File:Line | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in findings:
            msg = (f["message"] or "")[:100].replace("|", "\\|")
            cve = f.get("meta", {}).get("cve") or f.get("meta", {}).get("package")
            extra = f" `{cve}`" if cve else ""
            lines.append(f"| {f['severity']} | {f['tool']} | {f['rule_id']} | "
                         f"{f['path']}:{f['line']} | {msg}{extra} |")
    else:
        lines.append("No findings.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the security gate")
    parser.add_argument("--reports-dir", default="results")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--allowlist", default=None)
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--fail-on", action="store_true", help="exit 1 when verdict is WARN too")
    parser.add_argument(
        "--require",
        default="",
        help="Comma-separated required tool keys (semgrep,codeql,gitleaks,...). "
             "A missing report for a required tool fails the gate.",
    )
    args = parser.parse_args()

    config = load_json(args.config, {"fail_on": ["CRITICAL", "HIGH"], "warn_on": ["MEDIUM"]})
    allowlist_path = args.allowlist or config.get("allowlist_path")
    allowlist = load_allowlist(allowlist_path)
    output_dir = args.output_dir or args.reports_dir
    os.makedirs(output_dir, exist_ok=True)

    findings = discover(args.reports_dir)
    findings = enforce_required_reports(findings, args.require, args.reports_dir)
    active, suppressed, refused = apply_allowlist(findings, allowlist)

    for finding, entry in refused:
        print(
            f"::warning::REFUSED to suppress {finding.severity} finding "
            f"{finding.tool}/{finding.rule_id} at {finding.path} - "
            f"HIGH/CRITICAL findings cannot be hidden by the allowlist."
        )

    summary = build_summary(active, suppressed, refused, config)
    markdown = render_markdown(summary)

    with open(os.path.join(output_dir, "security-summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    with open(os.path.join(output_dir, "security-summary.md"), "w", encoding="utf-8") as fh:
        fh.write(markdown + "\n")

    print(markdown)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    verdict = summary["verdict"]
    if verdict == "FAIL":
        return 1
    if verdict == "WARN" and args.fail_on:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
