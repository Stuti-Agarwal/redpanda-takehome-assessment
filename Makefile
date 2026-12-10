# Short aliases: test (Go and Connect unit tests) and lint (gofmt, go vet, connect lint); up, down, vuln, eval and replay-dlq arrive with the compose file.
# Every target is a thin wrapper over one command so the README can show either form.
# No build logic lives here that CI does not also run.

CONNECT_IMAGE ?= docker.redpanda.com/redpandadata/connect:latest
# Lint and test only parse the configs; the DSN and webhook URL are placeholders.
CONNECT = docker run --rm -v "$(CURDIR)/connect:/c:ro" -v "$(CURDIR)/seed:/seed:ro" \
	-e CONNECT_DSN=postgres://x:y@pg/db -e ALERT_WEBHOOK_URL=http://stub/ $(CONNECT_IMAGE)

.PHONY: test test-go test-connect lint

test: test-go test-connect

# Set TEST_DSN to a Postgres superuser DSN to include the store and sink SQL tests.
# They work in their own schema (cvetriage_test) and leave other tables alone.
test-go:
	go test -race -count=1 ./...

test-connect:
	$(CONNECT) test /c/tests/enrich_route_test.yaml

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	$(CONNECT) lint --deprecated -r /c/resources.yaml '/c/streams/*.yaml' /c/offline/ingest_nvd.yaml
