"""Output formats: human text, JSON and SARIF 2.1.0 (for GitHub code scanning)."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .rules import RULES, SEVERITY_ORDER, Finding

_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def to_text(findings: list[Finding], files_scanned: int) -> str:
    if not findings:
        return f"dockerlint: {files_scanned} file(s) scanned, no findings."
    lines = []
    for f in findings:
        lines.append(f"{f.path}:{f.line}: [{f.severity.upper()}] {f.rule} {f.title}")
        lines.append(f"    {f.message}")
        lines.append(f"    fix: {f.fix}")
    c = Counter(f.severity for f in findings)
    summary = ", ".join(f"{c[s]} {s}" for s in sorted(c, key=lambda s: -SEVERITY_ORDER[s]))
    lines.append(f"\ndockerlint: {files_scanned} file(s) scanned, {len(findings)} finding(s) ({summary}).")
    return "\n".join(lines)


def to_json(findings: list[Finding], files_scanned: int) -> str:
    return json.dumps(
        {"files_scanned": files_scanned, "count": len(findings), "findings": [f.as_dict() for f in findings]},
        indent=2,
    )


def to_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule for f in findings}) or sorted(RULES)
    rules = [
        {
            "id": r,
            "name": RULES[r].title,
            "shortDescription": {"text": RULES[r].title},
            "help": {"text": RULES[r].fix},
            "defaultConfiguration": {"level": _SARIF_LEVEL[RULES[r].severity]},
        }
        for r in used
    ]
    results = [
        {
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.fix}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path.replace("\\", "/").lstrip("./") or f.path},
                    "region": {"startLine": f.line},
                }
            }],
        }
        for f in findings
    ]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "dockerlint", "version": __version__,
                                "informationUri": "https://github.com/nikbhtt/dockerlint", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
