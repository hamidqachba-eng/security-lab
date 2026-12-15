.PHONY: test lint

test:
	python3 -m pytest -q 02-ssh-bruteforce-detector 03-async-port-scanner 04-n8n-workflow-scanner 05-packet-lab
	bash 01-linux-audit/tests/run_tests.sh

lint:
	ruff check .
	shellcheck 01-linux-audit/audit.sh 01-linux-audit/tests/run_tests.sh
