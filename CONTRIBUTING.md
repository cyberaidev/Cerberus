# Contributing to Cerberus

Thanks for your interest in improving Cerberus. This guide covers local setup,
running the tests, and the code style.

## Dev setup

Requirements: Python 3.11+ and (optionally) Docker for the full stack.

```bash
make install        # creates .venv and installs the package + dev deps (editable)
```

This is equivalent to:

```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

Copy the example config if you want to override defaults:

```bash
cp .env.example .env
```

## Running it

```bash
make demo           # offline end-to-end demo (no AWS/OPA/Postgres/LLM needed)
make run            # uvicorn on http://localhost:8080
docker compose up --build   # full stack: gateway + OPA + Postgres
```

## Tests

```bash
make test           # unit + e2e (default; no Docker/OPA/Postgres required)
make test-int       # also runs integration tests (skipped when deps are absent)
```

Under the hood these run `pytest`:

```bash
.venv/bin/python -m pytest -q -m "not integration"   # what `make test` runs
.venv/bin/python -m pytest -q                         # everything
```

Test layout:

- `tests/unit` — pure-logic tests (models, stages, risk rules, audit chain, Cedar fail-safe).
- `tests/integration` — API/store tests (auth, approvals, execute flow, OPA, Postgres). Integration-only tests are marked `integration` and skip gracefully when their dependency is unavailable.
- `tests/e2e` — the demo scenario end-to-end.

Please add or update tests for any behavior change. Security-relevant changes
(auth, approvals, audit, policy) must keep their regression tests green — see
[`docs/SECURITY.md`](docs/SECURITY.md).

## Code style

We use **[ruff](https://docs.astral.sh/ruff/)** for linting and formatting
(config in `pyproject.toml`, line length 100, target py311):

```bash
make lint           # ruff check cerberus agent tests
make fmt            # ruff check --fix + ruff format
```

Please run `make fmt && make lint && make test` before opening a pull request.

Conventions:

- Type hints everywhere; `from __future__ import annotations` at the top of modules.
- Pydantic v2 models for request/response and internal DTOs.
- Keep enforcement **fail-closed**: new policy/risk paths should default to deny/
  require-approval on error, never to allow.
- Prefer small, pluggable interfaces (see how policy/audit backends are swapped
  behind a factory) so new engines/stores are easy to add.

## Commit messages

Use short, imperative, Conventional-Commits-style subjects, e.g.
`feat: add rate-limit risk rule` or `fix: reject expired approval on execute`.

## License

By contributing you agree that your contributions are licensed under the
Apache-2.0 License (see [`LICENSE`](LICENSE)).
