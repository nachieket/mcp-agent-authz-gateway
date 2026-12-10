.PHONY: install lint test demo attack check serve live-check

install:
	uv sync

lint:
	uv run ruff check src tests attacks scripts
	uv run ruff format --check src tests attacks scripts

test:
	uv run pytest -q

demo:
	uv run python -m northbridge_gateway.demo

attack:
	uv run python attacks/run_attacks.py

check: lint test attack

serve:
	uv run python -m northbridge_gateway.server

# Live acceptance run against your Entra tenant (interactive). See docs/LIVE_TEST_PLAN.md.
live-check:
	scripts/live-check.sh
