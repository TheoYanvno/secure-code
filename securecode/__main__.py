"""python -m securecode scan PATH [--format text|json|sarif] [--out FILE] [--exclude GLOB] [--fail-on low|medium|high|critical]
python -m securecode rules        lists every rule with its CWE"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_json, to_sarif, to_text
from .rules import RULES, SEVERITIES, at_least
from .scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="securecode", description="Find security flaws in source code and explain how to fix each one.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder or a file")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--out", help="write the report to this file instead of the screen")
    s.add_argument("--exclude", action="append", default=[], help='leave out paths matching this pattern, e.g. "examples/*" (repeatable)')
    s.add_argument("--fail-on", choices=SEVERITIES, default=None, help="exit with 1 when a finding is at least this severe (for CI)")
    sub.add_parser("rules", help="list the rules")
    a = ap.parse_args(argv)
    if a.cmd == "rules":
        for r in RULES.values():
            print(f"{r.id}  {r.severity:<8} CWE-{r.cwe:<5} {r.name}")
        return 0
    if not Path(a.path).exists():
        print(f"No such file or folder: {a.path}", file=sys.stderr)
        return 2
    findings = scan_path(a.path, a.exclude)
    report = {"text": to_text, "json": lambda f: to_json(f, a.path), "sarif": to_sarif}[a.format](findings)
    if a.out:
        Path(a.out).write_text(report, encoding="utf-8")
        print(f"Wrote {len(findings)} findings to {a.out}")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(report)
    return 1 if a.fail_on and any(at_least(f.severity, a.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
