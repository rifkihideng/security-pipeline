"""Static code-quality analysis (complexity, size, duplication, dead code).

Produces a JSON report consumed by the security gate and by `summarize.py`.
It only *reports* issues - it never rewrites source code. Recommendations are
included in each finding's message.

Supports:
  * Python  : accurate metrics via the `ast` module (McCabe complexity, function
              length, nesting, parameters, unused imports, god classes).
  * JS/TS   : heuristic metrics (function length, nesting, cyclomatic-complexity
              approximation, god classes). ESLint's rules are authoritative for
              JS; this script is a complementary, dependency-free check.
  * All     : file size and cross-file duplicate-code detection.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from collections import defaultdict

DEFAULTS = {
    "max_file_lines": 600,
    "max_function_lines": 60,
    "max_params": 8,
    "max_complexity": 10,
    "max_nesting": 4,
    "max_class_methods": 12,
    "dup_window": 6,
    "min_line_length": 8,
    "max_dup_blocks": 60,
}

EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist",
    "build", "coverage", ".next", "vendor", "site-packages", "target",
    ".idea", ".vscode", "results", "bin", "tests",
}

JS_COMPLEXITY_RE = re.compile(r"\b(if|for|while|switch|case|catch|finally|else\s+if)\b|[&|]{2}|\?")
JS_COMMENT_RE = re.compile(r"//.*$")
PY_COMMENT_RE = re.compile(r"#.*$")


class _McCabe(ast.NodeVisitor):
    def __init__(self):
        self.count = 1

    def visit_If(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_IfExp(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_For(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_AsyncFor(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_While(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_With(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_AsyncWith(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_Assert(self, node):  # noqa: N802
        self.count += 1
        self.generic_visit(node)

    def visit_BoolOp(self, node):  # noqa: N802
        self.count += len(node.values) - 1
        self.generic_visit(node)

    def visit_comprehension(self, node):
        self.count += 1
        self.generic_visit(node)


class _Nesting(ast.NodeVisitor):
    CONTROL = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)

    def __init__(self):
        self.max_depth = 0
        self._depth = 0

    def visit(self, node):
        is_control = isinstance(node, self.CONTROL)
        if is_control:
            self._depth += 1
            self.max_depth = max(self.max_depth, self._depth)
        super().visit(node)
        if is_control:
            self._depth -= 1


def analyze_python(path, findings, cfg):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()

    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return

    used_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used_names.add(node.id)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported = alias.asname or alias.name.split(".")[0]
                if imported not in used_names:
                    findings.append(_finding("unused-import", "LOW", path, node.lineno,
                                             f"Unused import '{imported}'. Remove it to keep the module lean."))
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                imported = alias.asname or alias.name
                if imported not in used_names:
                    findings.append(_finding("unused-import", "LOW", path, node.lineno,
                                             f"Unused import '{imported}'. Remove it to keep the module lean."))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            loc = node.end_lineno - node.lineno + 1
            params = len(node.args.args) + len(node.args.kwonlyargs)
            params += (1 if node.args.vararg else 0) + (1 if node.args.kwarg else 0)
            complexity = _McCabe().visit(node) or 1
            nesting = _Nesting()
            nesting.visit(node)
            if loc > cfg["max_function_lines"]:
                findings.append(_finding(
                    "function-too-long", "MEDIUM", path, node.lineno,
                    f"Function '{node.name}' is {loc} lines (limit {cfg['max_function_lines']}). "
                    "Extract cohesive blocks into smaller helper functions."))
            if complexity > cfg["max_complexity"]:
                findings.append(_finding(
                    "high-cyclomatic-complexity", "MEDIUM", path, node.lineno,
                    f"Function '{node.name}' has cyclomatic complexity {complexity} "
                    f"(limit {cfg['max_complexity']}). Split branches into separate functions "
                    "or replace conditionals with polymorphism/lookup tables."))
            if nesting.max_depth > cfg["max_nesting"]:
                findings.append(_finding(
                    "deep-nesting", "LOW", path, node.lineno,
                    f"Function '{node.name}' nests {nesting.max_depth} levels deep "
                    f"(limit {cfg['max_nesting']}). Invert conditionals / early-return to flatten."))
            if params > cfg["max_params"]:
                findings.append(_finding(
                    "too-many-parameters", "LOW", path, node.lineno,
                    f"Function '{node.name}' takes {params} parameters (limit {cfg['max_params']}). "
                    "Group related parameters into an object/dataclass."))
        elif isinstance(node, ast.ClassDef):
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if len(methods) > cfg["max_class_methods"]:
                findings.append(_finding(
                    "god-class", "MEDIUM", path, node.lineno,
                    f"Class '{node.name}' has {len(methods)} methods (limit {cfg['max_class_methods']}). "
                    "It likely has too many responsibilities; split it into smaller classes."))


def analyze_javascript(path, findings, cfg):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    lines = source.splitlines()

    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue
        header = re.match(
            r"^(?:(?:async)\s+)?(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>|([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{)",
            stripped,
        )
        if not header:
            continue
        name = header.group(1) or header.group(2) or header.group(3) or "<anonymous>"
        open_brace = line.find("{", header.end())
        body_start = idx
        if open_brace == -1:
            # look ahead for the opening brace
            found = False
            for ahead in range(idx + 1, min(idx + 4, len(lines))):
                if "{" in lines[ahead]:
                    body_start = ahead
                    found = True
                    break
            if not found:
                continue
        else:
            body_start = idx
        body = _extract_block(lines, body_start, open_brace if open_brace != -1 else lines[body_start].find("{"))
        if body is None:
            continue
        end_line, depth_max = body
        loc = end_line - idx + 1
        body_text = "\n".join(lines[idx:end_line + 1])
        complexity = 1 + len(JS_COMPLEXITY_RE.findall(body_text))
        if loc > cfg["max_function_lines"]:
            findings.append(_finding(
                "function-too-long", "MEDIUM", path, idx + 1,
                f"Function '{name}' is ~{loc} lines (limit {cfg['max_function_lines']}). "
                "Extract cohesive blocks into smaller functions."))
        if complexity > cfg["max_complexity"]:
            findings.append(_finding(
                "high-cyclomatic-complexity", "MEDIUM", path, idx + 1,
                f"Function '{name}' has approximate complexity {complexity} "
                f"(limit {cfg['max_complexity']}). Split branches into smaller functions."))
        if depth_max > cfg["max_nesting"]:
            findings.append(_finding(
                "deep-nesting", "LOW", path, idx + 1,
                f"Function '{name}' nests ~{depth_max} levels deep (limit {cfg['max_nesting']}). "
                "Use early returns to flatten conditionals."))


def _extract_block(lines, start, open_brace):
    depth = 0
    max_depth = 0
    started = False
    for i in range(start, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                started = True
                max_depth = max(max_depth, depth)
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return i, max_depth
    return None


def analyze_class_js(path, findings, cfg):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*class\s+([A-Za-z_$][\w$]*)", lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        open_brace = lines[i].find("{")
        if open_brace == -1:
            for ahead in range(i + 1, min(i + 4, len(lines))):
                if "{" in lines[ahead]:
                    open_brace = lines[ahead].find("{")
                    i = ahead
                    break
            else:
                i += 1
                continue
        block = _extract_block(lines, i, open_brace)
        if block is None:
            i += 1
            continue
        end_line, _ = block
        body = "\n".join(lines[i:end_line + 1])
        methods = len(re.findall(r"^\s*(?:static\s+)?(?:async\s+)?[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{", body, re.M))
        if methods > cfg["max_class_methods"]:
            findings.append(_finding(
                "god-class", "MEDIUM", path, i + 1,
                f"Class '{name}' has ~{methods} methods (limit {cfg['max_class_methods']}). "
                "Split it into smaller, single-responsibility classes."))
        i = end_line + 1


def analyze_file_size(path, findings, cfg):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    loc = len(lines)
    if loc > cfg["max_file_lines"]:
        findings.append(_finding(
            "file-too-large", "LOW", path, 1,
            f"File is {loc} lines (limit {cfg['max_file_lines']}). "
            "Consider splitting it into modules with a single responsibility."))


def normalize_line(line, ext):
    if ext == ".py":
        line = PY_COMMENT_RE.sub("", line)
    else:
        line = JS_COMMENT_RE.sub("", line)
    line = line.strip()
    if len(line) < 8:
        return None
    if set(line) <= set("{}()[];,=+-*/<>!&|.'\"`"):
        return None
    return line


def analyze_duplicates(files, findings, cfg):
    window = cfg["dup_window"]
    blocks = defaultdict(list)  # hash -> [(file, start_line), ...]
    for path in files:
        ext = os.path.splitext(path)[1]
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            norm = [normalize_line(line, ext) for line in fh]
        seq = [item for item in norm if item is not None]
        for start in range(0, len(seq) - window + 1):
            chunk = tuple(seq[start:start + window])
            key = hashlib.sha256("\n".join(chunk).encode("utf-8", "replace")).hexdigest()
            blocks[key].append((path, start + 1))
    reported = 0
    for key, occurrences in blocks.items():
        unique = {}
        for fpath, line in occurrences:
            unique.setdefault(fpath, []).append(line)
        distinct_files = list(unique.keys())
        if len(distinct_files) < 2:
            continue
        sample = distinct_files[:3]
        locations = "; ".join(f"{f}:{unique[f][0]}" for f in sample)
        findings.append(_finding(
            "duplicate-code", "MEDIUM", distinct_files[0], unique[distinct_files[0]][0],
            f"Duplicate {window}-line block found in {len(distinct_files)} files: {locations}. "
            "Extract the duplicated logic into a shared function/module."))
        reported += 1
        if reported >= cfg["max_dup_blocks"]:
            break


def _finding(rule_id, severity, path, line, message):
    return {"tool": "quality", "rule_id": rule_id, "severity": severity,
            "path": path, "line": line, "message": message, "meta": {}}


def iter_files(root):
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            ext = os.path.splitext(fname)[1]
            if ext in EXTENSIONS:
                files.append(os.path.join(dirpath, fname))
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description="Static code-quality analysis")
    parser.add_argument("--root", default=".")
    parser.add_argument("--output", default="results/quality.json")
    parser.add_argument("--max-file-lines", type=int, default=DEFAULTS["max_file_lines"])
    parser.add_argument("--max-function-lines", type=int, default=DEFAULTS["max_function_lines"])
    parser.add_argument("--max-complexity", type=int, default=DEFAULTS["max_complexity"])
    args = parser.parse_args()

    cfg = dict(DEFAULTS)
    cfg.update({
        "max_file_lines": args.max_file_lines,
        "max_function_lines": args.max_function_lines,
        "max_complexity": args.max_complexity,
    })

    files = iter_files(args.root)
    findings = []
    for path in files:
        ext = os.path.splitext(path)[1]
        try:
            analyze_file_size(path, findings, cfg)
            if ext == ".py":
                analyze_python(path, findings, cfg)
            elif ext in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"):
                analyze_javascript(path, findings, cfg)
                analyze_class_js(path, findings, cfg)
        except Exception as exc:  # noqa: BLE001 - one bad file must not abort the run
            findings.append(_finding("analysis-error", "LOW", path, 1, f"Could not analyze file: {exc}"))

    analyze_duplicates(files, findings, cfg)

    out_dir = os.path.dirname(args.output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)

    counts = defaultdict(int)
    for f in findings:
        counts[f["rule_id"]] += 1
    print(f"quality analysis: {len(findings)} issue(s) across {len(files)} file(s)")
    for rule, count in sorted(counts.items()):
        print(f"  - {rule}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
