.PHONY: help venv install test test-int lint fmt demo run up down verify-audit clean

PY := .venv/bin/python
PIP := .venv/bin/pip

help:
	@echo "Cerberus (morpheus) — make targets"
	@echo "  venv         create virtualenv"
	@echo "  install      install package + dev deps (editable)"
	@echo "  test         run unit + e2e tests (no Docker required)"
	@echo "  test-int     run integration tests too"
	@echo "  lint         ruff check"
	@echo "  fmt          ruff format + fix"
	@echo "  demo         run the offline end-to-end demo"
	@echo "  run          run the API with uvicorn"
	@echo "  up / down    docker compose up/down"
	@echo "  verify-audit call GET /v1/audit/verify against a running gateway"

venv:
	python3 -m venv .venv

install: venv
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"

test:
	$(PY) -m pytest -q -m "not integration"

test-int:
	$(PY) -m pytest -q

lint:
	.venv/bin/ruff check cerberus agent tests

fmt:
	.venv/bin/ruff check --fix cerberus agent tests
	.venv/bin/ruff format cerberus agent tests

demo:
	$(PY) -m agent.run_demo

run:
	.venv/bin/uvicorn cerberus.main:app --host 0.0.0.0 --port 8080 --reload

up:
	docker compose up --build

down:
	docker compose down -v

verify-audit:
	curl -s http://localhost:8080/v1/audit/verify | python3 -m json.tool

clean:
	rm -rf .venv .pytest_cache .ruff_cache .mypy_cache **/__pycache__ *.egg-info
