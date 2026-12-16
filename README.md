# dockerlint

A small, dependency-free linter that catches the Dockerfile mistakes that turn into security incidents: images running as root, secrets baked into layers, `curl | sh` installs, unpinned base images and world-writable files. It prints a fix for every finding, writes SARIF for GitHub code scanning, and returns a non-zero exit code so it can gate CI.

> Demo / open-source project. Defensive only: it reads your own Dockerfiles and never builds or runs anything.

## The problem

A Dockerfile is often written once, copied between services and never reviewed again. The same few mistakes keep shipping to production:

- the container runs as **root**, so any RCE in the app is root inside the container;
- an API key or password is set with `ENV` or `ARG` and stays readable in `docker history` forever;
- an install script is piped from the internet straight into `sh`;
- `FROM node:latest` quietly changes under you between builds;
- `COPY . .` with no `.dockerignore` drags `.git` and `.env` into the image.

## What it checks

| Rule | Severity | What it finds |
|---|---|---|
| DL001 | high | `FROM` with `:latest` or no tag |
| DL002 | low | base image pinned by tag but not by digest |
| DL003 | high | final stage runs as root (no `USER`, or `USER root` / `0`) |
| DL004 | high | secrets in `ENV`/`ARG` (secret-like names, or values shaped like AWS, GitHub, Slack, LLM keys or private keys) |
| DL005 | high | `curl`/`wget` piped into a shell, or `sh -c "$(curl ...)"` |
| DL006 | low | no `HEALTHCHECK` in the final stage |
| DL007 | medium | `ADD https://...` without `--checksum` |
| DL008 | medium | `sudo` inside `RUN` |
| DL009 | high | `chmod 777`, `a+rwx`, `o+w` |
| DL010 | medium | `EXPOSE 22` |
| DL011 | medium | `COPY .`/`ADD .` with no `.dockerignore` next to the Dockerfile |
| DL012 | medium | package installs over plain HTTP or with `--trusted-host`, `--allow-unauthenticated` and similar |
| DL013 | medium | `apt-get update` in its own layer (stale cache) |
| DL014 | low | package cache left in the layer (`apt` lists, pip without `--no-cache-dir`, `apk` without `--no-cache`) |

Multi-stage builds are understood: `USER` and `HEALTHCHECK` are checked on the final stage only, and `FROM builder` references to earlier stages are not treated as images.

## Quick start

```bash
pip install -e .
dockerlint scan .                         # every Dockerfile, *.dockerfile and Containerfile under .
dockerlint scan services/ --fail-on medium
dockerlint scan . --format sarif -o dockerlint.sarif
dockerlint rules
```

Example output on [`examples/bad/Dockerfile`](examples/bad/Dockerfile):

```
examples/bad/Dockerfile:1: [HIGH] DL001 Base image uses the :latest tag or no tag
    FROM python:latest: :latest means the base can change under you.
    fix: Pin a specific version tag, e.g. python:3.12-slim, so builds are reproducible.
examples/bad/Dockerfile:3: [HIGH] DL004 Secret passed through ENV or ARG
    ENV API_KEY contains a value that looks like a real credential.
    fix: Use BuildKit secrets (RUN --mount=type=secret) or inject at runtime; ...
...
dockerlint: 1 file(s) scanned, 12 finding(s) (6 high, 4 medium, 2 low).
```

[`examples/good/Dockerfile`](examples/good/Dockerfile) shows the hardened version: a multi-stage build, digest-pinned base, non-root user, health check and cleaned package caches. It passes with zero findings.

### Suppressing a finding

When a finding is a deliberate choice, say so next to the line:

```dockerfile
# dockerlint ignore=DL003
FROM gcr.io/distroless/static
```

Or skip rules for a whole run with `--ignore DL002,DL006`, or hide low-severity noise with `--min-severity medium`.

### Exit codes

`0` means no findings at or above `--fail-on` (default `high`), `1` means findings at that level, and `2` means no Dockerfiles were found.

## Use it in CI

GitHub Actions, with results uploaded to the Security tab:

```yaml
- run: pip install git+https://github.com/nikbhtt/dockerlint
- run: dockerlint scan . --format sarif -o dockerlint.sarif --fail-on none
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: dockerlint.sarif }
- run: dockerlint scan . --fail-on high      # the actual gate
```

pre-commit:

```yaml
- repo: https://github.com/nikbhtt/dockerlint
  rev: main
  hooks: [{ id: dockerlint }]
```

## Design choices

- **No dependencies.** It's a security tool that runs in CI, so it shouldn't add any supply-chain risk of its own. The parser handles continuations, comments inside continuations, the `escape` directive, exec vs shell form and multi-stage aliases.
- **Text-only analysis.** It never pulls or builds images, so it's fast (milliseconds per file) and safe to run on untrusted pull requests. The trade-off is that it can't see what a base image's default user is. DL003 therefore asks you to state `USER` explicitly rather than guessing.
- **Low false positives first.** Secret detection needs either a secret-like name with a value (or any `ARG`, since build args land in history) or a value matching a known key format. Names ending in `_FILE`, `_PATH` or `_URL` are treated as references, not secrets.
- **Every finding carries a fix**, because a linter that only complains gets turned off.
- **SARIF output**, so findings show up inline on pull requests through GitHub code scanning.

## Tests

```bash
pip install -e ".[test]"
pytest -q        # 15 test functions, 30 cases
```

The tests cover the parser, every rule with positive and negative cases (including the clean forms that must *not* fire), inline and CLI suppression, severity filtering, the `.dockerignore` context check, discovery patterns, the shape of the SARIF output, and CLI exit codes. CI runs them on Python 3.10 and 3.12, then checks that the good example passes and the bad one fails.

## Limits

- `ARG`/`ENV` values expanded at build time (`${VAR}`) are not resolved.
- Heredoc `RUN <<EOF` bodies are read as plain text, which works for the pattern rules but isn't a full shell parse.
- It complements, and doesn't replace, an image scanner (Trivy, Grype) for vulnerable packages.

## License

MIT
