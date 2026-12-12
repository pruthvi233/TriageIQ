.PHONY: setup replay scale test lint

setup:
	bash scripts/setup_kali.sh

replay:
	bash pipeline/replay_pcaps.sh

scale:
	python -m pipeline.count_alerts

test:
	pytest -q

lint:
	ruff check .
