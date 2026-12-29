"""Detect the programming languages present in the repository.

Used by the orchestrator workflow to feed the right languages to CodeQL and the
right set of required reports to the security gate. Writes GitHub Actions
outputs (`languages`, `required`, `has_js`, `has_py`) and prints a JSON summary.
"""
from __future__ import annotations

import json
import os
import sys

IGNORE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist",
    "build", "results", "bin", ".ruff_cache", "coverage", ".next", "vendor",
}
JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
PY_EXTS = {".py"}

# Tools whose reports the security gate always requires.
BASE_REQUIRED = ["semgrep", "codeql", "gitleaks", "trufflehog", "osv", "dependency-check", "quality"]


def detect(root: str):
    has_js = False
    has_py = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and not d.startswith(".")]
        for filename in filenames:
            ext = os.path.splitext(filename)[1].lower()
            if ext in JS_EXTS:
                has_js = True
            elif ext in PY_EXTS:
                has_py = True
    return has_js, has_py


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    has_js, has_py = detect(root)

    languages = []
    if has_js:
        languages.append("javascript-typescript")
    if has_py:
        languages.append("python")

    required = list(BASE_REQUIRED)
    if has_js:
        required.append("eslint")
    if has_py:
        required.append("ruff")

    summary = {
        "languages": ",".join(languages),
        "has_js": has_js,
        "has_py": has_py,
        "required": ",".join(required),
    }
    print(json.dumps(summary))

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"languages={','.join(languages)}\n")
            fh.write(f"required={','.join(required)}\n")
            fh.write(f"has_js={'true' if has_js else 'false'}\n")
            fh.write(f"has_py={'true' if has_py else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
