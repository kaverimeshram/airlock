VENV ?= .venv
PY := $(VENV)/bin/python
PORT ?= 8787
SUITE ?= banking
DEFENSE ?= airlock
N ?= 16

.PHONY: install dev demo bench test

install:
	uv sync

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

bench: $(VENV)/bin/python
	$(PY) -m bench.run --suite $(SUITE) --defense $(DEFENSE) --n $(N)

test: $(VENV)/bin/python
	$(PY) -m pytest -q tests/gateway
