# DonScan — Makefile
# Built by Cysec Don | cysecdon@gmail.com

.PHONY: install run dev test lint format clean docker-build docker-up docker-down migrate

# ── Python Environment ───────────────────────────────────────────
install:
	pip install -r requirements.txt
	pip install -e .

run:
	uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4

dev:
	uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# ── Testing ──────────────────────────────────────────────────────
test:
	pytest tests/ -v --tb=short

test-cov:
	pytest tests/ -v --cov=app --cov-report=html --cov-report=term

# ── Code Quality ─────────────────────────────────────────────────
lint:
	ruff check app/ tests/
	mypy app/

format:
	ruff format app/ tests/
	ruff check --fix app/ tests/

# ── Database ─────────────────────────────────────────────────────
migrate:
	alembic upgrade head

migrate-create:
	alembic revision --autogenerate -m "$(msg)"

migrate-rollback:
	alembic downgrade -1

# ── Docker ───────────────────────────────────────────────────────
docker-build:
	docker compose build

docker-up:
	docker compose up -d

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

# ── Cleanup ──────────────────────────────────────────────────────
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache htmlcov .mypy_cache .ruff_cache

# ── Info ─────────────────────────────────────────────────────────
info:
	@echo "DonScan v1.0.0 — Intelligent Vulnerability Discovery Platform"
	@echo "Built by Cysec Don | cysecdon@gmail.com"
