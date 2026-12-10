# Short aliases: up, up-offline, down, logs and ps for the compose stack; inventory and repo-check for the repository scan; test (Go and Connect unit tests) and lint (gofmt, go vet, connect lint).
# Every target is a thin wrapper over one command so the README can show either form.
# No build logic lives here that CI does not also run.

CONNECT_IMAGE ?= docker.redpanda.com/redpandadata/connect:4.122.0
COMPOSE ?= docker-compose
# Lint and test only parse the configs; the DSN and webhook URL are placeholders.
CONNECT = docker run --rm -v "$(CURDIR)/connect:/c:ro" -v "$(CURDIR)/seed:/seed:ro" \
	-e CONNECT_DSN=postgres://x:y@pg/db -e ALERT_WEBHOOK_URL=http://stub/ $(CONNECT_IMAGE)

SAMPLE_REPO ?= seed/sample-repo
SCAN = go run ./cmd/scan

.PHONY: up up-offline down clean logs ps migrate migrate-status test test-go test-connect lint replay-dlq inventory repo-check

# Builds the image and starts everything. The first start downloads the model (about 3.3 GB).
up:
	$(COMPOSE) up -d --build

# Same, but replays the recorded NVD sample instead of polling NVD.
up-offline:
	NVD_OFFLINE=1 $(COMPOSE) up -d --build

down:
	$(COMPOSE) down

# Also deletes the data volumes, including the downloaded model.
clean:
	$(COMPOSE) down -v

logs:
	$(COMPOSE) logs -f --tail=50

ps:
	$(COMPOSE) ps -a

# Applies pending schema migrations (db/migrations). `up` already does this; run it by hand after adding a file.
migrate:
	$(COMPOSE) run --rm migrate up

# Lists every migration as applied or pending.
migrate-status:
	$(COMPOSE) run --rm migrate status

# Writes seed/inventory.json: packages from the repository's lockfiles and its SBOM, plus the declared infrastructure.
# Compose builds the same file for itself at start; this copy is for reading, for lint and for the eval commands.
inventory:
	$(SCAN) inventory -repo $(SAMPLE_REPO) -sbom $(SAMPLE_REPO)/billing/bom.cdx.json -merge seed/infrastructure.json -out seed/inventory.json

# The whole repository check: the inventory, then which known vulnerabilities the Go code can actually call into (seed/reach.json).
# A module that does not build is named and skipped. The reach step needs the Go toolchain and the network (module proxy, vuln.go.dev).
repo-check: inventory
	$(SCAN) reach -repo $(SAMPLE_REPO) -out seed/reach.json
	@echo "start the stack with the results:"
	@echo "  REACH_PATH=/seed/reach.json FIX_MANIFEST_DIR=/$(SAMPLE_REPO) make up-offline"

test: test-go test-connect

# Set TEST_DSN to a Postgres superuser DSN to include the store and sink SQL tests.
# They work in their own schema (cvetriage_test) and leave other tables alone.
test-go:
	go test -race -count=1 ./...

test-connect: inventory
	$(CONNECT) test /c/tests/enrich_route_test.yaml

lint: inventory
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	$(CONNECT) lint --deprecated -r /c/resources.yaml '/c/streams/*.yaml' /c/offline/ingest_nvd.yaml /c/tools/replay_dlq.yaml

# Copies every record in triage.dlq back to the topic it came from. Run it once the cause is fixed.
replay-dlq:
	$(COMPOSE) run --rm --no-deps --entrypoint /redpanda-connect connect run /connect/tools/replay_dlq.yaml

# Failure drills against the running stack, e.g. `make drill-status` or `make drill-poison`. See scripts/drills.sh.
drill-%:
	scripts/drills.sh $*
