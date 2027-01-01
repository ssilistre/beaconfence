SHELL := /bin/bash
export PYTHONDONTWRITEBYTECODE := 1
export RUFF_NO_CACHE := true
.DEFAULT_GOAL := qa

.PHONY: olc qa build test
olc:
	set -eo pipefail; \
	trap 'echo "OLC: KALDI" >&2' ERR; \
	python3 -m tools.checks; \
	python3 .claude/test-kalitesi.py tests; \
	echo "OLC: GEÇTİ"

test:
	set -eo pipefail; \
	python3 -m tools.run_tests

build:
	set -eo pipefail; \
	python3 -m tools.build; \
	python3 -I -S dist/beaconfence.pyz --version

qa: olc
	set -eo pipefail; \
	trap 'echo "QA: KALDI" >&2' ERR; \
	count=$$(python3 -m tools.run_tests); \
	ruff check .; \
	$(MAKE) --no-print-directory build; \
	python3 .claude/kanit.py durum; \
	python3 -m tools.check_evidence; \
	echo "QA: GEÇTİ ($$count/$$count)"
