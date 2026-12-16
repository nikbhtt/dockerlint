"""dockerlint: a dependency-free Dockerfile hardening linter."""
from __future__ import annotations

import os

from .parser import Dockerfile, parse
from .rules import ALL_CHECKS, RULES, SEVERITY_ORDER, Finding, check_context

__all__ = ["lint_text", "lint_file", "find_dockerfiles", "Finding", "RULES", "parse", "Dockerfile"]
__version__ = "0.1.0"


def lint_text(text: str, path: str = "Dockerfile", context_dir: str | None = None,
              ignore: set[str] | None = None, min_severity: str = "low") -> list[Finding]:
    df = parse(text, path)
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(df))
    findings.extend(check_context(df, context_dir))

    ignore = {x.upper() for x in (ignore or set())}
    inline = {ins.line: ins.ignores for ins in df.instructions if ins.ignores}
    floor = SEVERITY_ORDER[min_severity]
    kept = [
        f for f in findings
        if f.rule not in ignore
        and f.rule not in inline.get(f.line, set())
        and SEVERITY_ORDER[f.severity] >= floor
    ]
    kept.sort(key=lambda f: (f.path, f.line, f.rule))
    return kept


def lint_file(path: str, check_context_dir: bool = True, **kw) -> list[Finding]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    ctx = os.path.dirname(os.path.abspath(path)) if check_context_dir else None
    return lint_text(text, path, context_dir=ctx, **kw)


def _is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile") or low == "containerfile"


def find_dockerfiles(paths: list[str]) -> list[str]:
    out = []
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__"}
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in skip)
            out.extend(os.path.join(root, f) for f in sorted(files) if _is_dockerfile(f))
    return out
