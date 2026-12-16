"""Command line interface.

    dockerlint scan [PATH ...] [--format text|json|sarif] [--fail-on high|medium|low|none]
                    [--min-severity low|medium|high] [--ignore DL002,DL006] [--no-context]
    dockerlint rules
"""
from __future__ import annotations

import argparse
import sys

from . import find_dockerfiles, lint_file
from .report import to_json, to_sarif, to_text
from .rules import RULES, SEVERITY_ORDER


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dockerlint", description="Dockerfile hardening linter")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="lint Dockerfiles in files or directories")
    s.add_argument("paths", nargs="*", default=["."])
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    s.add_argument("--min-severity", choices=["low", "medium", "high"], default="low")
    s.add_argument("--ignore", default="", help="comma-separated rule ids to skip")
    s.add_argument("--no-context", action="store_true", help="skip the .dockerignore check")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    sub.add_parser("rules", help="list the rules")
    a = p.parse_args(argv)

    if a.cmd == "rules":
        for r in RULES.values():
            print(f"{r.id}  {r.severity:<6}  {r.title}")
        return 0

    files = find_dockerfiles(a.paths)
    if not files:
        print("dockerlint: no Dockerfiles found", file=sys.stderr)
        return 2
    ignore = {x.strip().upper() for x in a.ignore.split(",") if x.strip()}
    findings = []
    for f in files:
        findings.extend(lint_file(f, check_context_dir=not a.no_context, ignore=ignore, min_severity=a.min_severity))

    if a.format == "json":
        out = to_json(findings, len(files))
    elif a.format == "sarif":
        out = to_sarif(findings)
    else:
        out = to_text(findings, len(files))
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)

    if a.fail_on == "none":
        return 0
    floor = SEVERITY_ORDER[a.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= floor for f in findings) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
