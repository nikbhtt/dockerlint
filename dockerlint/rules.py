"""Hardening rules. Each rule returns a list of Finding objects.

Severities: high, medium, low. A rule only reports what it can show from
the Dockerfile text itself; anything that needs the image or the build
context is out of scope, except the optional .dockerignore check.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from .parser import Dockerfile, Instruction

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    fix: str


RULES = {
    r.id: r
    for r in [
        Rule("DL001", "high", "Base image uses the :latest tag or no tag",
             "Pin a specific version tag, e.g. python:3.12-slim, so builds are reproducible."),
        Rule("DL002", "low", "Base image is not pinned by digest",
             "Add @sha256:<digest> to the image reference so a re-pushed tag cannot change what you build on."),
        Rule("DL003", "high", "Final stage runs as root",
             "Create an unprivileged user and switch to it with USER before CMD/ENTRYPOINT."),
        Rule("DL004", "high", "Secret passed through ENV or ARG",
             "Use BuildKit secrets (RUN --mount=type=secret) or inject at runtime; ENV/ARG values stay in image history."),
        Rule("DL005", "high", "Remote script piped straight into a shell",
             "Download to a file, verify a checksum or signature, then run it."),
        Rule("DL006", "low", "Final stage has no HEALTHCHECK",
             "Add a HEALTHCHECK so the orchestrator can detect a hung container (or HEALTHCHECK NONE to make the choice explicit)."),
        Rule("DL007", "medium", "ADD fetches a remote URL",
             "Use curl/wget with a pinned checksum, or ADD --checksum=sha256:<hash>."),
        Rule("DL008", "medium", "sudo used inside RUN",
             "RUN already executes as the current USER; switch USER explicitly instead of using sudo."),
        Rule("DL009", "high", "World-writable permissions (chmod 777)",
             "Grant the narrowest permissions needed, e.g. chmod 750 and chown to the app user."),
        Rule("DL010", "medium", "SSH port exposed",
             "Containers should not run sshd; use docker exec / kubectl exec for access."),
        Rule("DL011", "medium", "COPY of the whole build context without a .dockerignore",
             "Add a .dockerignore (exclude .git, .env, keys, node_modules) or copy only the files you need."),
        Rule("DL012", "medium", "Package index over plain HTTP or trusted-host override",
             "Use HTTPS indexes and remove --trusted-host / --allow-insecure-repositories flags."),
        Rule("DL013", "medium", "apt-get update run without install in the same layer",
             "Combine 'apt-get update && apt-get install ...' in one RUN so the cache cannot go stale."),
        Rule("DL014", "low", "Package manager cache left in the image",
             "Clean up in the same RUN: rm -rf /var/lib/apt/lists/*, pip --no-cache-dir, apk --no-cache."),
    ]
}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    title: str
    message: str
    fix: str
    path: str
    line: int

    def as_dict(self) -> dict:
        return self.__dict__.copy()


SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|auth)",
    re.I,
)
SECRET_VALUE_RES = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                       # AWS access key id
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),              # GitHub tokens
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),           # Slack tokens
    re.compile(r"sk-[A-Za-z0-9]{20,}"),                    # common LLM API key shape
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
PIPE_TO_SHELL_RE = re.compile(
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba)?sh\s+-c\s+[\"']?\$\((curl|wget)\b",
    re.I,
)
CHMOD_777_RE = re.compile(r"\bchmod\s+(-R\s+)?(0?777|a\+rwx|ugo\+rwx|o\+w)\b")
HTTP_INDEX_RE = re.compile(
    r"(--index-url|--extra-index-url|-i)\s+http://|--trusted-host\b|--allow-insecure-repositories|"
    r"--allow-unauthenticated|--no-check-certificate|\bnpm\s+config\s+set\s+strict-ssl\s+false",
    re.I,
)


def _mk(rule_id: str, df: Dockerfile, ins: Instruction | None, message: str, line: int | None = None) -> Finding:
    r = RULES[rule_id]
    return Finding(r.id, r.severity, r.title, message, r.fix, df.path, line if line is not None else (ins.line if ins else 1))


def _stage_names(df: Dockerfile) -> set[str]:
    return {s.alias.lower() for s in df.stages if s.alias}


def _split_image(ref: str) -> tuple[str, str | None, str | None]:
    """Return (name, tag, digest) for an image reference."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    name, tag = ref, None
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    return name, tag, digest


def check_base_images(df: Dockerfile) -> list[Finding]:
    out = []
    names = _stage_names(df)
    for st in df.stages:
        img = st.image
        low = img.lower()
        if not img or low == "scratch" or low in names or "$" in img:
            continue
        ins = next(i for i in df.instructions if i.line == st.line)
        name, tag, digest = _split_image(img)
        if digest:
            continue
        if tag is None or tag.lower() == "latest":
            out.append(_mk("DL001", df, ins, f"FROM {img}: {'no tag' if tag is None else ':latest'} means the base can change under you."))
        else:
            out.append(_mk("DL002", df, ins, f"FROM {img} is pinned by tag only."))
    return out


def check_user(df: Dockerfile) -> list[Finding]:
    if not df.stages:
        return []
    final = df.final_stage
    users = [i for i in df.in_stage(final) if i.keyword == "USER"]
    if not users:
        ins = next(i for i in df.instructions if i.line == df.stages[final].line)
        return [_mk("DL003", df, ins, "No USER instruction in the final stage, so the container runs as root.")]
    last = users[-1]
    who = last.value.split(":", 1)[0].strip().lower()
    if who in {"root", "0"}:
        return [_mk("DL003", df, last, f"USER {last.value} leaves the final stage running as root.")]
    return []


def _kv_pairs(value: str) -> list[tuple[str, str]]:
    """Parse ENV/ARG arguments into (key, value) pairs."""
    try:
        tokens = shlex.split(value, posix=True)
    except ValueError:
        tokens = value.split()
    pairs = []
    if tokens and "=" not in tokens[0] and len(tokens) >= 2:
        # legacy form: ENV KEY value with spaces
        return [(tokens[0], " ".join(tokens[1:]))]
    for t in tokens:
        k, sep, v = t.partition("=")
        pairs.append((k, v if sep else ""))
    return pairs


def check_secrets(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.keyword not in {"ENV", "ARG"}:
            continue
        for key, val in _kv_pairs(ins.value):
            literal_secret = any(rx.search(val) for rx in SECRET_VALUE_RES)
            named_secret = bool(SECRET_NAME_RE.search(key)) and not key.upper().endswith(("_FILE", "_PATH", "_URL"))
            if literal_secret:
                out.append(_mk("DL004", df, ins, f"{ins.keyword} {key} contains a value that looks like a real credential."))
            elif named_secret and (val or ins.keyword == "ARG"):
                how = "has a hard-coded value" if val else "is a build arg, which is recorded in image history"
                out.append(_mk("DL004", df, ins, f"{ins.keyword} {key} {how}."))
    return out


def _run_text(ins: Instruction) -> str:
    ef = ins.exec_form
    return " ".join(ef) if ef else ins.value


def check_run_commands(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.keyword != "RUN":
            continue
        cmd = _run_text(ins)
        if PIPE_TO_SHELL_RE.search(cmd):
            out.append(_mk("DL005", df, ins, "curl/wget output is executed without verification."))
        if re.search(r"(^|[;&|]\s*|\s)sudo\s", " " + cmd):
            out.append(_mk("DL008", df, ins, "sudo inside RUN hides which user the step really runs as."))
        if CHMOD_777_RE.search(cmd):
            out.append(_mk("DL009", df, ins, "chmod gives everyone write access."))
        if HTTP_INDEX_RE.search(cmd):
            out.append(_mk("DL012", df, ins, "Packages are fetched without TLS verification."))
        if re.search(r"\bapt(-get)?\s+update\b", cmd) and not re.search(r"\bapt(-get)?\s+(-\S+\s+)*install\b", cmd):
            out.append(_mk("DL013", df, ins, "apt-get update in its own layer is cached and goes stale."))
        cache_left = (
            (re.search(r"\bapt(-get)?\s+(-\S+\s+)*install\b", cmd) and "/var/lib/apt/lists" not in cmd)
            or (re.search(r"\bpip3?\s+install\b", cmd) and "--no-cache-dir" not in cmd and "PIP_NO_CACHE_DIR" not in cmd)
            or (re.search(r"\bapk\s+add\b", cmd) and "--no-cache" not in cmd)
        )
        if cache_left:
            out.append(_mk("DL014", df, ins, "Package cache stays in the layer and bloats the image."))
    return out


def check_add_and_expose(df: Dockerfile) -> list[Finding]:
    out = []
    for ins in df.instructions:
        if ins.keyword == "ADD":
            args = [a for a in (ins.exec_form or ins.value.split()) if not a.startswith("--")]
            has_checksum = "--checksum=" in ins.value
            if any(re.match(r"https?://", a) for a in args[:-1]) and not has_checksum:
                out.append(_mk("DL007", df, ins, "ADD downloads a remote file with no integrity check."))
        if ins.keyword == "EXPOSE":
            ports = re.findall(r"\b(\d+)(?:/tcp)?\b", ins.value)
            if "22" in ports:
                out.append(_mk("DL010", df, ins, "EXPOSE 22 suggests an SSH server inside the container."))
    return out


def check_context(df: Dockerfile, context_dir: str | None) -> list[Finding]:
    if context_dir is None:
        return []
    if os.path.exists(os.path.join(context_dir, ".dockerignore")):
        return []
    out = []
    for ins in df.instructions:
        if ins.keyword not in {"COPY", "ADD"} or "--from=" in ins.value:
            continue
        args = [a for a in (ins.exec_form or ins.value.split()) if not a.startswith("--")]
        if len(args) >= 2 and any(a in {".", "./", "*"} for a in args[:-1]):
            out.append(_mk("DL011", df, ins, f"{ins.keyword} {ins.value} sends the whole context, which may include .git or .env files."))
    return out


ALL_CHECKS = [check_base_images, check_user, check_secrets, check_run_commands, check_add_and_expose]


def check_healthcheck(df: Dockerfile) -> list[Finding]:
    if not df.stages:
        return []
    final = df.final_stage
    if any(i.keyword == "HEALTHCHECK" for i in df.in_stage(final)):
        return []
    ins = next(i for i in df.instructions if i.line == df.stages[final].line)
    return [_mk("DL006", df, ins, "No HEALTHCHECK in the final stage.")]


ALL_CHECKS.append(check_healthcheck)
