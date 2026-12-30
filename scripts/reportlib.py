"""Normalization layer for every security-tool report format.

No third-party dependencies: runs on any GitHub-hosted runner Python.

Each loader turns one tool report into a list of :class:`Finding` objects with a
unified severity vocabulary (CRITICAL/HIGH/MEDIUM/LOW/INFO). Severity strings are
the single source of truth for the security gate.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


@dataclass
class Finding:
    tool: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Severity helpers
# --------------------------------------------------------------------------- #
def normalize_severity(value: Any, default: str = "LOW") -> str:
    if value is None:
        return default
    text = str(value).strip().upper()
    if text in ("CRITICAL", "CRIT"):
        return "CRITICAL"
    if text in ("HIGH", "ERROR", "SEVERE"):
        return "HIGH"
    if text in ("MEDIUM", "MODERATE", "WARN", "WARNING"):
        return "MEDIUM"
    if text in ("LOW", "MINOR"):
        return "LOW"
    if text in ("INFO", "INFORMATIONAL", "NOTE", "NONE", "IGNORED"):
        return "INFO"
    return default


def cvss31_base_score(vector: Any) -> Optional[float]:
    """Compute a CVSS 3.x base score from a vector string, or None if unusable."""
    if not vector or not str(vector).upper().startswith("CVSS:3"):
        return None
    parts: Dict[str, str] = {}
    for piece in str(vector).split("/")[1:]:
        if ":" in piece:
            key, val = piece.split(":", 1)
            parts[key] = val.upper()

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts.get("AV"))
    ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC"))
    ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI"))
    scope = parts.get("S")
    c = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("C"))
    i = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("I"))
    a = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("A"))
    if scope == "C":
        pr = {"N": 0.85, "L": 0.68, "H": 0.5}.get(parts.get("PR"))
    else:
        pr = {"N": 0.85, "L": 0.62, "H": 0.27}.get(parts.get("PR"))
    if None in (av, ac, ui, pr, c, i, a) or scope not in ("U", "C"):
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)  # type: ignore[operator]
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui  # type: ignore[operator]
    if impact <= 0:
        return 0.0
    if scope == "U":
        base = min(impact + exploitability, 10.0)
    else:
        base = min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(base * 10 - 1e-6) / 10.0


def severity_from_cvss(vector: Any) -> Optional[str]:
    score = cvss31_base_score(vector)
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


# --------------------------------------------------------------------------- #
# Loaders
# --------------------------------------------------------------------------- #
def _read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _shorten(text: Any, limit: int = 400) -> str:
    text = "" if text is None else str(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def load_semgrep(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for res in data.get("results", []):
        extra = res.get("extra", {})
        sev = normalize_severity(extra.get("severity"), "LOW")
        metadata = extra.get("metadata", {}) or {}
        meta = {
            k: metadata.get(k)
            for k in ("cwe", "owasp", "category", "confidence", "subcategory")
            if metadata.get(k)
        }
        findings.append(
            Finding(
                tool="semgrep",
                rule_id=res.get("check_id", ""),
                severity=sev,
                path=res.get("path", ""),
                line=res.get("start", {}).get("line", 1),
                message=_shorten(extra.get("message")),
                meta=meta,
            )
        )
    return findings


def load_codeql_sarif(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for run in data.get("runs", []):
        tool = run.get("tool", {})
        driver = tool.get("driver", {})
        driver_name = driver.get("name")
        # CodeQL ships rule metadata under tool.extensions[].rules (one entry
        # per language pack) while tool.driver.rules is usually empty. Index
        # rules from both places so security-severity/tags can be resolved.
        rules = {}
        rule_sources = [driver.get("rules", []) or []]
        for ext in tool.get("extensions", []) or []:
            rule_sources.append(ext.get("rules", []) or [])
        for source in rule_sources:
            for rule in source:
                rules[(driver_name, rule.get("id"))] = rule
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get((driver_name, rid), {})
            props = rule.get("properties", {}) or {}
            sec_sev = props.get("security-severity")
            tags = props.get("tags", []) or []
            if sec_sev:
                try:
                    value = float(sec_sev)
                    sev = (
                        "CRITICAL" if value >= 9.0
                        else "HIGH" if value >= 7.0
                        else "MEDIUM" if value >= 4.0
                        else "LOW"
                    )
                except (TypeError, ValueError):
                    sev = "LOW"
            else:
                level = res.get("level", "warning")
                sev = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "LOW")
            if "security" not in tags:
                sev = "INFO"
            uri, line = "", 1
            for loc in res.get("locations", []):
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", uri)
                region = phys.get("region", {})
                line = region.get("startLine", line)
                if uri:
                    break
            msg = res.get("message", {})
            if isinstance(msg, dict):
                msg = msg.get("text", "")
            findings.append(
                Finding(
                    tool="codeql",
                    rule_id=rid,
                    severity=sev,
                    path=uri,
                    line=line,
                    message=_shorten(msg),
                    meta={"security_severity": sec_sev, "tags": tags},
                )
            )
    return findings


def load_gitleaks(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for entry in data if isinstance(data, list) else []:
        findings.append(
            Finding(
                tool="gitleaks",
                rule_id=entry.get("RuleID", ""),
                severity="HIGH",
                path=entry.get("File", ""),
                line=entry.get("StartLine", 1),
                message=_shorten(entry.get("Description")),
                meta={
                    "commit": entry.get("Commit"),
                    "entropy": entry.get("Entropy"),
                    "fingerprint": entry.get("Fingerprint"),
                    "tags": entry.get("Tags"),
                },
            )
        )
    return findings


def load_trufflehog(path: str) -> List[Finding]:
    findings: List[Finding] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            verified = bool(obj.get("Verified"))
            detector = obj.get("DetectorName", "unknown-detector")
            src = obj.get("SourceMetadata", {}).get("Data", {}) or {}
            git = src.get("Git", {}) or {}
            fpath = obj.get("File") or git.get("file", "") or src.get("Filesystem", {}).get("file", "")
            commit = obj.get("Commit") or git.get("commit", "")
            try:
                line = int(obj.get("Line") or git.get("line") or 1)
            except (TypeError, ValueError):
                line = 1
            findings.append(
                Finding(
                    tool="trufflehog",
                    rule_id=detector,
                    severity="HIGH" if verified else "MEDIUM",
                    path=fpath,
                    line=line,
                    message=f"{detector} ({'verified' if verified else 'unverified'})",
                    meta={"verified": verified, "commit": commit},
                )
            )
    return findings


def load_eslint(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for file_obj in data if isinstance(data, list) else []:
        fp = file_obj.get("filePath", "")
        for msg in file_obj.get("messages", []):
            rid = msg.get("ruleId") or "syntax-error"
            sev = "MEDIUM" if msg.get("severity", 2) == 2 else "LOW"
            if rid.startswith("security/"):
                sev = "MEDIUM"
            findings.append(
                Finding(
                    tool="eslint",
                    rule_id=rid,
                    severity=sev,
                    path=fp,
                    line=msg.get("line", 1),
                    message=_shorten(msg.get("message")),
                    meta={"column": msg.get("column"), "node_type": msg.get("nodeType")},
                )
            )
    return findings


def _ruff_severity(code: str) -> str:
    """Map a Ruff rule code to a gate severity.

    Only injection/code-execution/secret Bandit rules are treated as HIGH;
    the rest of the security rules are MEDIUM (warn), and lint rules are
    LOW/INFO so the gate is not flooded with false positives.
    """
    if not code.startswith("S"):
        if code.startswith("B"):
            return "MEDIUM"
        if code.startswith(("E", "F", "W", "PL")):
            return "LOW"
        return "INFO"
    high = {"S102", "S105", "S301", "S307", "S602", "S603", "S605", "S606", "S607", "S608"}
    return "HIGH" if code in high else "MEDIUM"


def load_ruff(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for item in data if isinstance(data, list) else []:
        code = item.get("code", "")
        findings.append(
            Finding(
                tool="ruff",
                rule_id=code,
                severity=_ruff_severity(code),
                path=item.get("filename", ""),
                line=item.get("location", {}).get("row", 1),
                message=_shorten(item.get("message")),
                meta={"url": item.get("url"), "noqa_row": item.get("noqa_row")},
            )
        )
    return findings


def _osv_severity(vuln: Dict[str, Any]) -> str:
    db_sev = (vuln.get("database_specific") or {}).get("severity")
    if db_sev:
        return normalize_severity(db_sev, "MEDIUM")
    for entry in vuln.get("severity", []) or []:
        if str(entry.get("type", "")).upper().startswith("CVSS_V3"):
            sev = severity_from_cvss(entry.get("score"))
            if sev:
                return sev
    for entry in vuln.get("severity", []) or []:
        if str(entry.get("type", "")).upper().startswith("CVSS_V2"):
            score = entry.get("score")
            if isinstance(score, str):
                m = re.search(r"\d+(\.\d+)?", score)
                if m:
                    val = float(m.group(0))
                    if val >= 7.0:
                        return "HIGH"
                    if val >= 4.0:
                        return "MEDIUM"
                    return "LOW"
    return "MEDIUM"


def _osv_cve(vuln: Dict[str, Any]) -> Optional[str]:
    for alias in vuln.get("aliases", []) or []:
        if str(alias).upper().startswith("CVE-"):
            return alias
    vid = vuln.get("id", "")
    return vid if str(vid).upper().startswith("CVE-") else None


def _osv_fixed(vuln: Dict[str, Any]) -> Optional[str]:
    for affected in vuln.get("affected", []) or []:
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if "fixed" in event:
                    return event["fixed"]
    return None


def load_osv(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for res in data.get("results", []) or []:
        source_path = (res.get("source") or {}).get("path", "")
        for pkg in res.get("packages", []) or []:
            pkg_info = pkg.get("package", {}) or {}
            for vuln in pkg.get("vulnerabilities", []) or []:
                findings.append(
                    Finding(
                        tool="osv-scanner",
                        rule_id=vuln.get("id", ""),
                        severity=_osv_severity(vuln),
                        path=source_path,
                        line=1,
                        message=_shorten(vuln.get("summary") or vuln.get("details")),
                        meta={
                            "package": pkg_info.get("name"),
                            "version": pkg_info.get("version"),
                            "ecosystem": pkg_info.get("ecosystem"),
                            "cve": _osv_cve(vuln),
                            "fixed_version": _osv_fixed(vuln),
                        },
                    )
                )
    return findings


def load_dependency_check(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for dep in data.get("dependencies", []) or []:
        fname = dep.get("fileName", "")
        for vuln in dep.get("vulnerabilities", []) or []:
            cvss = None
            if (vuln.get("cvssv3") or {}).get("baseScore") is not None:
                cvss = (vuln.get("cvssv3") or {}).get("baseScore")
            elif (vuln.get("cvssv2") or {}).get("score") is not None:
                cvss = (vuln.get("cvssv2") or {}).get("score")
            findings.append(
                Finding(
                    tool="dependency-check",
                    rule_id=vuln.get("name", ""),
                    severity=normalize_severity(vuln.get("severity"), "MEDIUM"),
                    path=fname,
                    line=1,
                    message=_shorten(vuln.get("description")),
                    meta={"cvss": cvss, "cwes": vuln.get("cwes"), "package": fname},
                )
            )
    return findings


def load_zap(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    risk_map = {3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "INFO"}
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            # ZAP writes riskcode/confidence as JSON strings (e.g. "2"), not
            # ints. Normalize so the risk_map lookup does not silently map
            # every alert to INFO.
            try:
                risk = int(alert.get("riskcode", 0))
            except (TypeError, ValueError):
                risk = 0
            instances = alert.get("instances", []) or []
            uri = instances[0].get("uri", "") if instances else ""
            findings.append(
                Finding(
                    tool="zap",
                    rule_id=str(alert.get("pluginid", "")),
                    severity=risk_map.get(risk, "INFO"),
                    path=uri,
                    line=1,
                    message=f"{alert.get('name', '')}",
                    meta={
                        "riskdesc": alert.get("riskdesc"),
                        "confidence": alert.get("confidence"),
                        "count": alert.get("count"),
                        "solution": _shorten(alert.get("solution")),
                    },
                )
            )
    return findings


def load_quality(path: str) -> List[Finding]:
    data = _read_json(path)
    findings: List[Finding] = []
    for item in data if isinstance(data, list) else []:
        findings.append(
            Finding(
                tool="quality",
                rule_id=item.get("rule_id", "quality-issue"),
                severity=normalize_severity(item.get("severity"), "LOW"),
                path=item.get("path", ""),
                line=item.get("line", 1),
                message=_shorten(item.get("message")),
                meta=item.get("meta", {}),
            )
        )
    return findings


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #
def discover(reports_dir: str) -> List[Finding]:
    """Walk a directory and normalize every recognized report file."""
    import os

    findings: List[Finding] = []
    if not os.path.isdir(reports_dir):
        return findings
    for root, _dirs, files in os.walk(reports_dir):
        for name in sorted(files):
            lower = name.lower()
            if not (lower.endswith(".json") or lower.endswith(".sarif")):
                continue
            path = os.path.join(root, name)
            matched = False
            # Explicit, order-aware matching.
            if "dependency-check" in lower:
                findings.extend(_safe_load(load_dependency_check, path))
                matched = True
            elif "codeql" in lower:
                findings.extend(_safe_load(load_codeql_sarif, path))
                matched = True
            elif "semgrep" in lower:
                findings.extend(_safe_load(load_semgrep, path))
                matched = True
            elif "gitleaks" in lower:
                findings.extend(_safe_load(load_gitleaks, path))
                matched = True
            elif "trufflehog" in lower:
                findings.extend(_safe_load(load_trufflehog, path))
                matched = True
            elif "osv" in lower:
                findings.extend(_safe_load(load_osv, path))
                matched = True
            elif "zap" in lower:
                findings.extend(_safe_load(load_zap, path))
                matched = True
            elif "eslint" in lower:
                findings.extend(_safe_load(load_eslint, path))
                matched = True
            elif "ruff" in lower:
                findings.extend(_safe_load(load_ruff, path))
                matched = True
            elif "quality" in lower:
                findings.extend(_safe_load(load_quality, path))
                matched = True
            if not matched and lower.endswith(".sarif"):
                # Fallback: any SARIF we did not recognize is still a valid SARIF;
                # CodeQL parser handles the standard schema for most producers.
                findings.extend(_safe_load(load_codeql_sarif, path))
    return findings


def _safe_load(loader, path: str) -> List[Finding]:
    try:
        return loader(path)
    except Exception as exc:  # noqa: BLE001 - reporting must never crash
        return [Finding(tool="reportlib", rule_id="parse-error", severity="INFO",
                        path=path, line=1, message=f"Could not parse report: {exc}")]


def sort_by_severity(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), f.path, f.rule_id),
        reverse=True,
    )
