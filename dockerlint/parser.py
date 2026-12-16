"""Minimal, dependency-free Dockerfile parser.

It understands what the rules need: line continuations, comments,
parser directives, JSON (exec) vs shell form, multi-stage builds and
inline suppressions of the form ``# dockerlint ignore=DL003,DL006``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

_IGNORE_RE = re.compile(r"#\s*dockerlint\s+ignore=([A-Za-z0-9_,\s]+)", re.I)
_DIRECTIVE_RE = re.compile(r"^#\s*(syntax|escape|check)\s*=", re.I)


@dataclass
class Instruction:
    keyword: str          # upper-cased, e.g. "RUN"
    value: str            # raw argument text, continuations joined
    line: int             # 1-based line where the instruction starts
    end_line: int
    stage: int            # index of the build stage it belongs to
    ignores: set[str] = field(default_factory=set)

    @property
    def exec_form(self) -> list[str] | None:
        """Return the JSON array for exec-form instructions, else None."""
        v = self.value.strip()
        if v.startswith("["):
            try:
                data = json.loads(v)
            except json.JSONDecodeError:
                return None
            if isinstance(data, list) and all(isinstance(x, str) for x in data):
                return data
        return None


@dataclass
class Stage:
    index: int
    image: str            # image reference as written (may be a prior stage name)
    alias: str | None
    line: int
    platform: str | None = None


@dataclass
class Dockerfile:
    path: str
    instructions: list[Instruction]
    stages: list[Stage]

    def in_stage(self, idx: int) -> list[Instruction]:
        return [i for i in self.instructions if i.stage == idx]

    @property
    def final_stage(self) -> int:
        return len(self.stages) - 1


def _escape_char(lines: list[str]) -> str:
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if not s.startswith("#"):
            break
        m = re.match(r"^#\s*escape\s*=\s*(\S)", s, re.I)
        if m:
            return m.group(1)
        if not _DIRECTIVE_RE.match(s):
            break
    return "\\"


def parse(text: str, path: str = "Dockerfile") -> Dockerfile:
    lines = text.splitlines()
    esc = _escape_char(lines)
    instructions: list[Instruction] = []
    stages: list[Stage] = []
    pending_ignores: set[str] = set()

    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            m = _IGNORE_RE.search(stripped)
            if m:
                pending_ignores |= {x.strip().upper() for x in m.group(1).split(",") if x.strip()}
            i += 1
            continue

        start = i
        parts = []
        cur = raw.rstrip()
        while True:
            if cur.endswith(esc):
                parts.append(cur[:-1])
                i += 1
                # skip comment lines and blank lines inside a continuation
                while i < len(lines) and lines[i].strip().startswith("#"):
                    i += 1
                if i >= len(lines):
                    break
                cur = lines[i].rstrip()
                continue
            parts.append(cur)
            break
        joined = " ".join(p.strip() for p in parts if p.strip())
        i += 1

        kw, _, rest = joined.partition(" ")
        kw = kw.upper()
        rest = rest.strip()
        trailing = _IGNORE_RE.search(rest) if kw != "RUN" else None
        ignores = set(pending_ignores)
        pending_ignores = set()

        if kw == "FROM":
            tokens = rest.split()
            platform = None
            while tokens and tokens[0].startswith("--"):
                flag = tokens.pop(0)
                if flag.startswith("--platform="):
                    platform = flag.split("=", 1)[1]
            image = tokens[0] if tokens else ""
            alias = tokens[2] if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
            stages.append(Stage(len(stages), image, alias, start + 1, platform))

        stage_idx = max(len(stages) - 1, 0)
        if trailing:
            ignores |= {x.strip().upper() for x in trailing.group(1).split(",") if x.strip()}
        instructions.append(Instruction(kw, rest, start + 1, i, stage_idx, ignores))

    return Dockerfile(path, instructions, stages)
