.PHONY: setup redteam release proxy ui test lint fmt

PY ?= python

setup:            ## install, plus the spaCy model Presidio uses for names
	$(PY) -m pip install -e ".[dev]"
	$(PY) -m spacy download en_core_web_lg

redteam:          ## measure every guard on the labelled sets
	$(PY) -m safegate.cli redteam --out examples/redteam_report.json

release:          ## go/no-go from evaluation, data-quality and red-team evidence
	$(PY) -m safegate.cli release --eval examples/eval_dev_set.json --dq examples/data_quality_report.json \
		--redteam examples/redteam_report.json --out RELEASE.md

proxy:            ## guarded proxy in front of the manuals RAG API (UPSTREAM_URL)
	uvicorn safegate.proxy:app --port 8100

ui:
	streamlit run ui/streamlit_app.py

test:
	$(PY) -m pytest -q --cov=safegate --cov-report=term-missing

lint:
	ruff check . && ruff format --check .

fmt:
	ruff check --fix . && ruff format .
