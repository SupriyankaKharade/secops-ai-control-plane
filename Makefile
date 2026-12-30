.PHONY: install test lint run up down logs

install:
	python -m pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check src tests

run:
	uvicorn secops.api.main:app --reload

up:
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f api
