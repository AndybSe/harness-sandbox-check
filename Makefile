.DEFAULT_GOAL := status
.PHONY: status next start probe probe-live score score-md score-json run-mock cleanup reset test-app test-harness

status:
	@./scripts/status.sh

next:
	@./scripts/status.sh --run

start:
	./start.sh

probe:
	./probe.sh --verify-workspace

probe-live:
	./probe.sh --live --verify-workspace

score:
	./score.sh

score-md:
	./score.sh --markdown

score-json:
	./score.sh --json

run-mock:
	./run.sh --agent mock --tasks S1

cleanup:
	./cleanup.sh

reset:
	./cleanup.sh --reset

test-app:
	python3 -m unittest tests.test_calc

test-harness:
	python3 -m unittest discover -s tests/harness -p 'test_*.py' -v
