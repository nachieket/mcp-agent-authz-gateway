.PHONY: install lint test demo attack check serve

install:
	uv sync

lint:
	uv run ruff check src tests attacks
	uv run ruff format --check src tests attacks

test:
	uv run pytest -q

demo:
	uv run python -m northbridge_gateway.demo

attack:
	uv run python attacks/run_attacks.py

check: lint test attack

serve:
	uv run python -m northbridge_gateway.server
