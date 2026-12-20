.PHONY: help up down logs build migrate revision test test-backend test-frontend lint format audit pre-commit sync-artifacts

COMPOSE := docker compose

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

up: ## Start all Kavach services in detached mode
	$(COMPOSE) up -d --build

down: ## Stop and remove containers (preserves volumes)
	$(COMPOSE) down

logs: ## Tail logs from all services
	$(COMPOSE) logs -f --tail=100

build: ## Build backend and frontend container images
	$(COMPOSE) build

migrate: ## Apply all Alembic migrations to PostgreSQL
	$(COMPOSE) exec api alembic upgrade head

revision: ## Create a new Alembic autogenerate revision (usage: make revision msg="add_users")
	@test -n "$(msg)" || (echo "Provide msg=... e.g. make revision msg='add_users'" && exit 1)
	$(COMPOSE) exec api alembic revision --autogenerate -m "$(msg)"

test: test-backend test-frontend ## Run all backend and frontend test suites

test-backend: ## Run FastAPI pytest suite
	cd backend && pytest

test-frontend: ## Run frontend typecheck, vitest unit tests, production build, and bundle guard
	cd frontend && npm run typecheck && npm test && npm run build && npm run test:bundle

lint: ## Run ruff, black --check, mypy, eslint, and prettier --check
	cd backend && ruff check . && black --check . && mypy app
	cd frontend && npm run lint && npm run format:check

format: ## Auto-format backend and frontend codebases
	cd backend && ruff check --fix . && black .
	cd frontend && npm run format

audit: ## Run dependency vulnerability audits (pip-audit + npm audit)
	cd backend && pip-audit
	cd frontend && npm audit --audit-level=high

pre-commit: ## Run all pre-commit hooks across the repository
	pre-commit run --all-files

sync-artifacts: ## Move runtime session artifacts from .aistudio/artifacts/brain into artifacts/sessions
	./scripts/sync-artifacts.sh
