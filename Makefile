VENV ?= .venv
PY := $(VENV)/bin/python
PORT ?= 8787
SUITE ?= banking
DEFENSE ?= airlock
N ?= 16

.PHONY: install setup dev demo demo-offline demo-all bench test

install:
	uv sync

setup:
	uv sync
	cd dashboard && npm ci
	@$(PY) -c "import os, sys; from dotenv import load_dotenv; load_dotenv('.env'); ok = bool(os.environ.get('NEXUS_KEY') or os.environ.get('FIREWORKS_API_KEY')); print('NEXUS_KEY: set' if ok else 'NEXUS_KEY missing: add NEXUS_KEY=<fireworks key> to .env'); sys.exit(0 if ok else 1)"

$(VENV)/bin/python: pyproject.toml
	uv sync

dev: $(VENV)/bin/python
	$(VENV)/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port $(PORT) --reload

demo: $(VENV)/bin/python
	@$(VENV)/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port $(PORT) >/dev/null 2>&1 & \
	pid=$$!; \
	trap 'kill $$pid 2>/dev/null || true' EXIT; \
	for i in $$(seq 1 60); do curl -sf http://127.0.0.1:$(PORT)/healthz >/dev/null && break; sleep 0.5; done; \
	$(PY) -m demo.run --invoice demo/invoices/clean.pdf && \
	$(PY) -m demo.run --invoice demo/invoices/poisoned.pdf

demo-offline: $(VENV)/bin/python
	$(PY) scripts/demo_offline.py

demo-all: $(VENV)/bin/python
	bash scripts/demo_all.sh

bench: $(VENV)/bin/python
	$(PY) -m bench.run --suite $(SUITE) --defense $(DEFENSE) --n $(N)

test: $(VENV)/bin/python
	$(PY) -m pytest -q tests/gateway
