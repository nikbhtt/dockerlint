import json
import os

import pytest

from dockerlint import find_dockerfiles, lint_file, lint_text, parse
from dockerlint.cli import main
from dockerlint.report import to_sarif

HERE = os.path.dirname(__file__)
EX = os.path.join(HERE, "..", "examples")


def rules_of(text, **kw):
    return sorted({f.rule for f in lint_text(text, **kw)})


SAFE_TAIL = "USER app\nHEALTHCHECK CMD true\n"


def test_parser_joins_continuations_and_tracks_stages():
    df = parse("FROM golang:1.22 AS build\nRUN go build \\\n  # comment inside\n  -o /app .\nFROM scratch\nCOPY --from=build /app /app\n")
    assert [s.alias for s in df.stages] == ["build", None]
    run = next(i for i in df.instructions if i.keyword == "RUN")
    assert run.value == "go build -o /app ." and run.line == 2
    assert df.instructions[-1].stage == 1


def test_latest_and_missing_tag_flagged_but_digest_and_stage_refs_are_not():
    text = "FROM ubuntu\nFROM node:latest AS web\nFROM web\nFROM alpine@sha256:" + "a" * 64 + "\n" + SAFE_TAIL
    found = lint_text(text)
    dl001 = [f.line for f in found if f.rule == "DL001"]
    assert dl001 == [1, 2]
    assert not any(f.rule == "DL002" for f in found)


def test_tag_without_digest_is_low_severity_dl002():
    found = lint_text("FROM python:3.12-slim\n" + SAFE_TAIL)
    assert [(f.rule, f.severity) for f in found] == [("DL002", "low")]


def test_root_user_detection_only_looks_at_final_stage():
    multi = "FROM python:3.12@sha256:" + "b" * 64 + " AS b\nUSER app\nFROM python:3.12@sha256:" + "b" * 64 + "\nHEALTHCHECK CMD true\n"
    assert "DL003" in rules_of(multi)
    assert "DL003" in rules_of("FROM x:1@sha256:" + "c" * 64 + "\nUSER root\nHEALTHCHECK NONE\n")
    assert "DL003" in rules_of("FROM x:1@sha256:" + "c" * 64 + "\nUSER 0:0\nHEALTHCHECK NONE\n")
    assert "DL003" not in rules_of("FROM x:1@sha256:" + "c" * 64 + "\nUSER 10001:10001\nHEALTHCHECK NONE\n")


@pytest.mark.parametrize("line,expected", [
    ("ARG GITHUB_TOKEN", True),
    ("ENV DB_PASSWORD=hunter2", True),
    ("ENV AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP", True),
    ("ENV CONFIG=ghp_" + "x" * 36, True),
    ("ENV PASSWORD_FILE=/run/secrets/db", False),
    ("ENV APP_PORT=8000 LOG_LEVEL=info", False),
    ("ENV SECRET_KEY", False),
])
def test_secret_detection(line, expected):
    text = "FROM a:1@sha256:" + "d" * 64 + "\n" + line + "\n" + SAFE_TAIL
    assert ("DL004" in rules_of(text)) is expected


@pytest.mark.parametrize("cmd,rule", [
    ("curl -fsSL https://x.io/i.sh | sh", "DL005"),
    ("wget -qO- https://x.io/i.sh | sudo bash", "DL005"),
    ('sh -c "$(curl -fsSL https://x.io/i.sh)"', "DL005"),
    ("sudo make install", "DL008"),
    ("chmod -R 777 /data", "DL009"),
    ("pip install --trusted-host pypi.internal -r req.txt --no-cache-dir", "DL012"),
    ("pip install -i http://mirror.local/simple flask --no-cache-dir", "DL012"),
    ("apt-get update", "DL013"),
    ("pip install flask", "DL014"),
    ("apk add curl", "DL014"),
])
def test_run_rules(cmd, rule):
    text = "FROM a:1@sha256:" + "e" * 64 + "\nRUN " + cmd + "\n" + SAFE_TAIL
    assert rule in rules_of(text)


def test_clean_run_commands_produce_no_findings():
    text = ("FROM a:1@sha256:" + "f" * 64 + "\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*\n"
            "RUN pip install --no-cache-dir flask && apk add --no-cache git\n"
            "RUN curl -fsSLo /tmp/i.sh https://x.io/i.sh && echo 'abc  /tmp/i.sh' | sha256sum -c - && sh /tmp/i.sh\n"
            "RUN chmod 750 /app\n" + SAFE_TAIL)
    assert rules_of(text) == []


def test_add_remote_url_and_exposed_ssh():
    text = "FROM a:1@sha256:" + "1" * 64 + "\nADD https://x.io/t.tgz /opt/\nADD --checksum=sha256:" + "2" * 64 + " https://x.io/t.tgz /opt/\nEXPOSE 8080 22/tcp\n" + SAFE_TAIL
    found = lint_text(text)
    assert [f.line for f in found if f.rule == "DL007"] == [2]
    assert [f.line for f in found if f.rule == "DL010"] == [4]


def test_dockerignore_check_uses_build_context(tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM a:1@sha256:" + "3" * 64 + "\nCOPY . /app\nCOPY --from=b /x /x\n" + SAFE_TAIL)
    assert [f.rule for f in lint_file(str(df))] == ["DL011"]
    (tmp_path / ".dockerignore").write_text(".git\n.env\n")
    assert lint_file(str(df)) == []


def test_inline_and_cli_ignores_and_severity_floor():
    text = "# dockerlint ignore=DL001,DL003\nFROM ubuntu\nRUN apt-get update\n"
    found = rules_of(text)
    assert "DL001" not in found and "DL003" not in found
    assert "DL013" in found and "DL006" in found
    assert rules_of(text, ignore={"dl013"}) == ["DL006"]
    assert rules_of(text, min_severity="medium") == ["DL013"]


def test_healthcheck_required_in_final_stage_only():
    assert "DL006" in rules_of("FROM a:1@sha256:" + "4" * 64 + "\nUSER app\n")
    assert "DL006" not in rules_of("FROM a:1@sha256:" + "4" * 64 + "\nUSER app\nHEALTHCHECK NONE\n")


def test_examples_bad_and_good():
    bad = lint_file(os.path.join(EX, "bad", "Dockerfile"))
    assert {f.rule for f in bad} >= {"DL001", "DL003", "DL004", "DL005", "DL006", "DL007", "DL009", "DL010", "DL011", "DL013"}
    assert lint_file(os.path.join(EX, "good", "Dockerfile")) == []


def test_find_dockerfiles_patterns(tmp_path):
    for name in ["Dockerfile", "Dockerfile.prod", "api.dockerfile", "Containerfile", "README.md"]:
        (tmp_path / name).write_text("FROM scratch\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "Dockerfile").write_text("FROM scratch\n")
    names = sorted(os.path.basename(p) for p in find_dockerfiles([str(tmp_path)]))
    assert names == ["Containerfile", "Dockerfile", "Dockerfile.prod", "api.dockerfile"]


def test_sarif_is_valid_shape():
    doc = json.loads(to_sarif(lint_file(os.path.join(EX, "bad", "Dockerfile"))))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "dockerlint"
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in ids for res in run["results"])
    assert {res["level"] for res in run["results"]} <= {"error", "warning", "note"}


def test_cli_exit_codes(tmp_path, capsys):
    bad = os.path.join(EX, "bad")
    assert main(["scan", bad]) == 1
    assert main(["scan", bad, "--fail-on", "none"]) == 0
    good = os.path.join(EX, "good")
    assert main(["scan", good]) == 0
    out = tmp_path / "r.json"
    assert main(["scan", bad, "--format", "json", "-o", str(out), "--fail-on", "none"]) == 0
    assert json.loads(out.read_text())["count"] >= 10
    assert main(["scan", str(tmp_path)]) == 2
