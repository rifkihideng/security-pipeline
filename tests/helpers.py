"""Shared helpers for the security pipeline test suite.

The suite is intentionally self-contained and stdlib-only (unittest), so it
runs on any Python 3.9+ environment without pip installs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FIXTURES = os.path.join(REPO_ROOT, "tests", "fixtures")
SCRIPTS = os.path.join(REPO_ROOT, "scripts")

# Make reportlib/security_gate/... importable without installing anything.
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


def make_temp(files):
    """Write {relative_path: content} into a fresh temp dir and return its path."""
    base = tempfile.mkdtemp(prefix="secpipe-test-")
    for rel, content in files.items():
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    return base


def fixture(name):
    """Absolute path to a static fixture under tests/fixtures."""
    return os.path.join(FIXTURES, name)


def which(tool):
    return shutil.which(tool)


def has_docker():
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=15
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def run(cmd, cwd=None, timeout=180):
    """Run a command, return CompletedProcess (utf-8, errors replaced)."""
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )
