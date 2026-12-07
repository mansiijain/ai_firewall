.PHONY: bootstrap doctor lint typecheck test check workflow-lint demo down clean

UV ?= uv

bootstrap:
	$(UV) python pin 3.11
	$(UV) sync --all-groups

doctor:
	$(UV) run fogguard doctor

lint:
	$(UV) run ruff check src tests
	$(UV) run ruff format --check src tests

typecheck:
	$(UV) run mypy src

test:
	$(UV) run pytest -v --basetemp=.pytest_tmp

check: lint typecheck test

workflow-lint:
	$(UV) run fogguard workflow lint workflows/detect-and-respond.yaml --sarif artifacts/workflows/detect-and-respond.sarif

demo:
	$(UV) run fogguard deploy local

down:
	$(UV) run fogguard deploy down

clean:
	$(UV) run python -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
