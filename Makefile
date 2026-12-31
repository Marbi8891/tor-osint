.DEFAULT_GOAL := help
PY ?= python3

.PHONY: help install test lint format check web up down clean lock dist-check

help: ## Muestra esta ayuda
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

install: ## Instala el paquete con dependencias de desarrollo
	$(PY) -m pip install -e ".[dev]"

test: ## Ejecuta los tests (sin red)
	pytest

lint: ## Comprueba estilo y formato
	ruff check .
	ruff format --check .

format: ## Corrige estilo y formato
	ruff check --fix .
	ruff format .

check: lint test ## Lint + tests (lo mismo que el CI)

web: ## Arranca la interfaz web local
	tor-osint web --open

up: ## Levanta la interfaz web con Docker Compose (sin salida a Internet)
	docker compose up -d --build

down: ## Para los contenedores
	docker compose down

clean: ## Borra cachés y artefactos de build
	rm -rf build dist .pytest_cache .ruff_cache src/*.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

lock: ## Regenera las dependencias fijadas de la imagen Docker (requiere uv)
	uv pip compile -q --generate-hashes --python-version 3.13 --universal --no-header --upgrade pyproject.toml -o docker/requirements.lock
	sed -i '1i # Generado con: make lock' docker/requirements.lock

dist-check: ## Construye el paquete dos veces y comprueba que es idéntico (requiere build)
	rm -rf dist build/repro
	SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct) $(PY) -m build --outdir dist .
	SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct) $(PY) -m build --outdir build/repro .
	cd dist && sha256sum * | tee ../build/repro/SUMS
	cd build/repro && sha256sum -c SUMS
