.PHONY: install test lint lab-up lab-down clean

install:
	python3 -m pip install -e . pytest

test:
	PYTHONPATH=src python3 -m pytest

lab-up:
	docker compose -f lab/docker-compose.yml up -d

lab-down:
	docker compose -f lab/docker-compose.yml down

clean:
	rm -rf build dist src/*.egg-info .pytest_cache
