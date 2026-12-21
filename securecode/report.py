"""Findings as text for a person, JSON for tools and the dashboard, and SARIF 2.1.0 for GitHub code scanning."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .rules import RULES, SEVERITIES
from .scanner import Finding

SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
SCORE = {"low": "3.0", "medium": "5.5", "high": "8.0", "critical": "9.5"}  # GitHub's security-severity


def summary(findings: list[Finding]) -> dict:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in reversed(SEVERITIES)} | {"total": len(findings)}


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "No security findings. 🎉"
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    out = []
    for f in sorted(findings, key=lambda f: (order[f.severity], f.file, f.line)):
        out.append(f"[{f.severity.upper()}] {f.rule} {f.name} (CWE-{f.cwe})\n  {f.file}:{f.line}:{f.column}  {f.code}\n  Why: {f.why}\n  Fix: {f.fix}")
    s = summary(findings)
    out.append(f"{s['total']} findings: " + ", ".join(f"{s[k]} {k}" for k in reversed(SEVERITIES) if s[k]))
    return "\n\n".join(out)


def to_json(findings: list[Finding], target: str) -> str:
    return json.dumps({"tool": "SecureCode", "version": __version__, "target": target, "summary": summary(findings),
                       "findings": [f.as_dict() for f in findings]}, indent=2)


def to_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule for f in findings} or RULES)
    rules = [{
        "id": r.id, "name": r.name.title().replace(" ", ""), "shortDescription": {"text": r.name},
        "fullDescription": {"text": r.why}, "help": {"text": r.fix, "markdown": f"**Why:** {r.why}\n\n**Fix:** {r.fix}"},
        "helpUri": r.cwe_url, "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{r.cwe}"], "security-severity": SCORE[r.severity]},
    } for r in (RULES[i] for i in used)]
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = [{
        "ruleId": f.rule, "ruleIndex": index[f.rule], "level": SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.name}: {f.detail or f.why} {f.fix}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": f.line, "startColumn": f.column}}}],
    } for f in findings]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "SecureCode", "version": __version__, "informationUri": "https://github.com/TheoYanvno/secure-code", "rules": rules}},
                                 "results": results}]}, indent=2)
