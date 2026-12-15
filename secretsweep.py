#!/usr/bin/env python3
"""secretsweep — a tiny local secret scanner for codebases (stdlib only).

Scans files for leaked credentials before you push: cloud keys, tokens,
private keys, and high-entropy assignments. No network, no dependencies —
your code never leaves your machine.

Usage:
    python3 secretsweep.py [PATH] [--json] [--entropy 4.5]

Exit code 1 when findings exist (CI-friendly), 0 when clean.
Suppress a line with a trailing ``# secretsweep:allow`` comment.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
ASSIGNMENT = re.compile(
    r"""(?ix)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['"]([^'"]{12,})['"]"""
)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
PLACEHOLDERS = ("example", "placeholder", "your-", "changeme", "xxxx", "test", "dummy")


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    preview: str


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def _preview(secret: str) -> str:
    return secret[:4] + "…" + secret[-2:] if len(secret) > 8 else "…"


def scan_text(text: str, path: str = "<text>", entropy_threshold: float = 4.5) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "secretsweep:allow" in line:
            continue
        for rule, pattern in PATTERNS:
            for match in pattern.finditer(line):
                findings.append(Finding(path, lineno, rule, _preview(match.group(0))))
        for match in ASSIGNMENT.finditer(line):
            value = match.group(1)
            if any(p in value.lower() for p in PLACEHOLDERS):
                continue
            if shannon_entropy(value) >= entropy_threshold:
                findings.append(Finding(path, lineno, "high-entropy-assignment", _preview(value)))
    return findings


def scan_path(root: Path, entropy_threshold: float = 4.5) -> list[Finding]:
    findings: list[Finding] = []
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and not (set(p.parts) & SKIP_DIRS)
    )
    for file in files:
        try:
            text = file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable — not a text secret carrier
        findings.extend(scan_text(text, str(file), entropy_threshold))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a codebase for leaked secrets, locally.")
    parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--entropy", type=float, default=4.5, help="entropy threshold")
    args = parser.parse_args(argv)

    findings = scan_path(Path(args.path), args.entropy)
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif findings:
        for f in findings:
            print(f"{f.path}:{f.line}  [{f.rule}]  {f.preview}")
        print(f"\n{len(findings)} potential secret(s) found. Rotate anything real.")
    else:
        print("Clean — no secrets found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
