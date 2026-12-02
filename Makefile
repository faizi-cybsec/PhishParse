.PHONY: install test lint run-phish run-legit

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check phishparse tests
	ruff format --check phishparse tests
	mypy phishparse

run-phish:
	phishparse triage samples/phishing.eml

run-legit:
	phishparse triage samples/legit.eml
