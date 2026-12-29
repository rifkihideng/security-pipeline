"""Strip raw secret values from TruffleHog JSON-lines output.

TruffleHog's JSON contains both a raw and a redacted secret. We never want the
raw value written to logs or persisted as a workflow artifact, so this script
removes every raw-secret key and forces the redacted value.
"""
from __future__ import annotations

import json
import sys


def redact(obj):
    if isinstance(obj, dict):
        cleaned = {}
        for key, value in obj.items():
            if "raw" in key.lower():
                continue
            if key == "Redacted":
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = redact(value)
        return cleaned
    if isinstance(obj, list):
        return [redact(item) for item in obj]
    return obj


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: redact_trufflehog.py <input.jsonl> <output.jsonl>", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    written = 0
    with open(src, "r", encoding="utf-8", errors="replace") as fin, open(dst, "w", encoding="utf-8") as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            fout.write(json.dumps(redact(obj), separators=(",", ":")) + "\n")
            written += 1
    print(f"redacted {written} trufflehog findings -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
