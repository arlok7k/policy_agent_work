PYTHON ?= python3

.PHONY: install lint typecheck test check security-mutations audit lock migrate seed-dev openapi openapi-check

install:
	$(PYTHON) -m pip install --require-hashes -r requirements.lock

lint:
	$(PYTHON) -m ruff check backend scripts
	$(PYTHON) -m ruff format --check backend scripts

typecheck:
	$(PYTHON) -m mypy backend/app scripts

test:
	mkdir -p .cache/coverage
	$(PYTHON) -m pytest --cov=app --cov-branch --cov-report=term-missing --cov-report=json:.cache/coverage/backend.json --cov-fail-under=93
	$(PYTHON) -m scripts.check_coverage .cache/coverage/backend.json

openapi:
	PYTHONPATH=backend $(PYTHON) scripts/export_openapi.py

openapi-check:
	PYTHONPATH=backend $(PYTHON) scripts/export_openapi.py --check

check: lint typecheck openapi-check test

# Requires a no-IP namespace and explicitly disposable PostgreSQL/Redis services.
security-mutations:
	$(PYTHON) -m scripts.security_mutations

migrate:
	PYTHONPATH=backend $(PYTHON) -m alembic upgrade head

seed-dev:
	PYTHONPATH=backend $(PYTHON) scripts/seed_dev.py

audit:
	$(PYTHON) -m pip_audit --disable-pip --require-hashes -r requirements.lock --progress-spinner off
	$(PYTHON) -m piplicenses --with-system --fail-on UNKNOWN --format=plain
	$(PYTHON) scripts/check_secrets.py

lock:
	$(PYTHON) -m piptools compile --extra dev --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url --no-emit-trusted-host --output-file=requirements.lock pyproject.toml
	$(PYTHON) -m piptools compile --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url --no-emit-trusted-host --constraint=requirements.lock --output-file=requirements-runtime.lock pyproject.toml
