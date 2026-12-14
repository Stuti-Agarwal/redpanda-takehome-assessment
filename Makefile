# Short aliases: demo (scan, then start with the results), up, up-offline, down, logs and ps for the compose stack; inventory and repo-check for the repository scan; test (Go and Connect unit tests) and lint (gofmt, go vet, golangci-lint, connect lint); tools builds the pinned golangci-lint into ./bin.
# Every target is a thin wrapper over one command so the README can show either form.
# No build logic lives here that CI does not also run.

CONNECT_IMAGE ?= docker.redpanda.com/redpandadata/connect:4.122.0
COMPOSE ?= docker-compose
# Lint and test only parse the configs; the DSN and webhook URL are placeholders.
# The fixed hostname is the run mark connect/tests/resend_test.yaml expects.
CONNECT = docker run --rm --hostname connect-test -v "$(CURDIR)/connect:/c:ro" -v "$(CURDIR)/seed:/seed:ro" \
	-e CONNECT_DSN=postgres://x:y@pg/db -e ALERT_WEBHOOK_URL=http://stub/ -e REPLAY_START_MS=0 $(CONNECT_IMAGE)

SAMPLE_REPO ?= seed/sample-repo
# Your own inventory (README, Use it on your own software): the declared assets merged in, and the repository's SBOM (empty for none).
ASSETS ?= seed/infrastructure.json
SBOM ?= $(SAMPLE_REPO)/billing/bom.cdx.json
SCAN = go run ./cmd/scan
# The image `make repo-check` scans. It must already be in the local Docker daemon; nothing is pulled for you.
IMAGE ?= alpine:3.14.0

.PHONY: demo up up-offline down clean logs ps migrate migrate-status test test-go test-connect merged-view lint golangci-version tools hooks replay-dlq reroute retriage-all inventory repo-check repo-graph model-text e2e

# The whole demo from a clean clone, with nothing but Docker and make: the three-repository graph scan
# (`make repo-graph`, run in the Go image the Dockerfile builds with, as your user so seed/graph/ stays yours),
# then the stack in offline mode with those results loaded. The scan needs the network: the Go module proxy,
# vuln.go.dev and api.osv.dev. Every run downloads its Go modules again; nothing is cached between runs.
GO_IMAGE ?= golang:1.27
# The settings that point the stack at the scan results; `make repo-graph` prints them, `make demo` uses them.
GRAPH_ENV = INVENTORY_PATH=/seed/graph/inventory.json REACH_PATH=/seed/graph/reach.json VULNS_PATH=/seed/graph/vulns.json GRAPH_PATH=/seed/graph/scan.json FIX_MANIFEST_DIR=/seed/repos
demo:
	@echo "==> 1/2 scanning the repositories in seed/repos.json into seed/graph/ (in $(GO_IMAGE))"
	docker run --rm -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/go \
		-v "$(CURDIR):/src" -w /src $(GO_IMAGE) make repo-graph
	@echo "==> 2/2 starting the stack offline with the graph loaded (first start downloads the model, about 6.6 GB)"
	$(GRAPH_ENV) $(MAKE) up-offline
	@echo "==> running. The workers are triaging the recorded CVEs; on the bundled CPU model that takes several minutes."
	@echo "    board:    http://127.0.0.1:$${API_PORT:-8080}/"
	@echo "    console:  http://127.0.0.1:$${CONSOLE_PORT:-8081}/  (Redpanda Console: topics, records, consumer lag)"
	@echo "    progress: make drill-status    logs: make logs    stop: make down"

# Builds the image and starts everything. The first start downloads the model (about 6.6 GB).
# It first stops if Docker has less memory than the services' caps add up to (scripts/preflight.sh).
up:
	scripts/preflight.sh
	$(COMPOSE) up -d --build

# Same, but replays the recorded NVD sample instead of polling NVD.
up-offline:
	scripts/preflight.sh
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

# Writes seed/inventory.json (and seed/keys.json, the lookup keys the Connect tests answer from): packages from the repository's lockfiles, its SBOM and any image scanned so far (seed/images/), plus the declared infrastructure.
# Compose builds the repository part of this file for itself at start; this copy is for reading, for lint, for the eval commands and for a stack that should also know the images.
inventory:
	$(SCAN) inventory -repo $(SAMPLE_REPO) $(foreach f,$(SBOM) $(wildcard seed/images/*.cdx.json),-sbom $(f)) -merge $(ASSETS) -out seed/inventory.json
	$(SCAN) keys -inventory seed/inventory.json -out seed/keys.json

# The whole check, on the sample repository and one image that is already in the local Docker daemon:
#   image     -> seed/images/<image>.cdx.json  (syft, pinned, in a container with no network)
#   inventory -> seed/inventory.json
#   reach     -> seed/reach.json               (Go modules; needs the Go toolchain, the module proxy and vuln.go.dev)
#   vulns     -> seed/vulns.json               (sends ecosystem, package name and version of each scanned package not matched by seed/osv_skip.json to api.osv.dev; OSV_OFFLINE=1 skips it)
# A step that cannot run says so and writes no file; a missing file means "not checked" to the stack, never "nothing found".
repo-check:
	mkdir -p seed/images
	$(SCAN) image -ref $(IMAGE) -out seed/images/$(subst /,_,$(subst :,_,$(IMAGE))).cdx.json
	$(MAKE) inventory
	$(SCAN) reach -repo $(SAMPLE_REPO) -out seed/reach.json
	$(SCAN) vulns -inventory seed/inventory.json -out seed/vulns.json -osv-skip seed/osv_skip.json
	@echo "start the stack with the results:"
	@echo "  INVENTORY_PATH=/seed/inventory.json REACH_PATH=/seed/reach.json VULNS_PATH=/seed/vulns.json FIX_MANIFEST_DIR=/$(SAMPLE_REPO) make up-offline"

test: test-go test-connect

# Set TEST_DSN to a Postgres superuser DSN to include the store and sink SQL tests.
# They work in their own schema (cvetriage_test) and leave other tables alone.
test-go:
	go test -race -count=1 ./...

# The directory form (as Redpanda's own taskfile uses) runs every YAML test under connect/tests, so a new one needs no entry here.
test-connect: inventory
	$(CONNECT) test /c/tests/...

# Every open PR into feature/merge-reach-confidence merged onto it in a throwaway worktree, then gofmt, go vet and make test there (scripts/merged-view.sh; CI runs it too).
merged-view:
	scripts/merged-view.sh

# The one place the golangci-lint version is set for local runs; ci.yml installs the same version by checksum.
GOLANGCI_LINT_VERSION = 2.16.0
# The copy make tools builds in ./bin (gitignored), if there is one, else the one on PATH.
GOLANGCI_LINT = $(or $(wildcard $(CURDIR)/bin/golangci-lint),golangci-lint)
# Downloads golangci-lint through the Go module proxy and builds it into ./bin; nothing is installed outside the repository.
tools:
	GOBIN=$(CURDIR)/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION)

# A release binary prints "has version 2.16.0", a go install build "has version v2.16.0".
golangci-version:
	@$(GOLANGCI_LINT) version 2>/dev/null | grep -qE "has version v?$(GOLANGCI_LINT_VERSION) " || { echo "make lint needs golangci-lint v$(GOLANGCI_LINT_VERSION), the version CI pins. Run make tools to build it into ./bin (go install, which downloads it through the Go module proxy)."; exit 1; }

lint: inventory golangci-version
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	$(GOLANGCI_LINT) run ./...
	$(CONNECT) lint --deprecated -r /c/resources.yaml '/c/streams/*.yaml' /c/offline/ingest_nvd.yaml /c/tools/replay_dlq.yaml /c/tools/resend.yaml

# Builds the text-only model in the host Ollama (no download beyond the published tag): the same weights without the
# image/audio projector and the draft model. The compose stack builds it in the bundled Ollama as its default LLM_MODEL.
# On the Mac (13 December 2026, 44 dev rows) it scored as the published tag did (priority acceptable
# 41 of 44, exact 31; one vendor answer and one publish decision differed) but took 24.4 s per CVE against 14.2 s:
# without the draft model there is no speculative decoding.
model-text:
	LLM_MODEL=gemma4:e4b-it-q4_K_M-text sh scripts/model-pull.sh

# Copies every record in triage.dlq back to the topic it came from. Run it once the cause is fixed.
# REPLAY_START_MS is the next whole second: `date +%s` has no milliseconds on macOS, and rounding down would make a
# dead letter written earlier in the same second look like one from this run and stop the replay on it. A record that
# fails again before that second ends is copied again; the repeat ends with the second.
replay-dlq:
	$(COMPOSE) run --rm --no-deps -e REPLAY_START_MS=$$(($$(date +%s) + 1))000 $(if $(REPLAY_IDLE_TIMEOUT),-e REPLAY_IDLE_TIMEOUT=$(REPLAY_IDLE_TIMEOUT)) --entrypoint /redpanda-connect connect run /connect/tools/replay_dlq.yaml

# After an inventory change (a new scan loaded, an asset added or upgraded): sends every stored CVE back as it was triaged, and every
# other CVE in cve.raw back through enrich_route. The worker re-runs the model only where the inventory matches changed; see connect/tools/resend.yaml.
reroute:
	$(COMPOSE) run --rm --no-deps -e RESEND=all --entrypoint /redpanda-connect connect run /connect/tools/resend.yaml

# After a prompt-version bump: sends every stored CVE back as it was triaged. The worker re-runs the model only where the stored prompt version differs.
retriage-all:
	$(COMPOSE) run --rm --no-deps -e RESEND=stored --entrypoint /redpanda-connect connect run /connect/tools/resend.yaml

# Failure drills against the running stack, e.g. `make drill-status` or `make drill-poison`. See scripts/drills.sh.
drill-%:
	scripts/drills.sh $*

# Several repositories at once: every source in seed/repos.json is scanned (inventory, call paths, OSV) into seed/graph/.
# scan.json holds one snapshot per source; inventory.json, reach.json and vulns.json are derived from it for the worker.
# A source that fails keeps its previous snapshot, marked stale. The stack loads the graph into Postgres at start (service graph-load).
repo-graph:
	$(SCAN) all -config seed/repos.json -out seed/graph -merge seed/infrastructure.json -osv-skip seed/osv_skip.json
	@echo "start the stack with the results:"
	@echo "  $(GRAPH_ENV) make up-offline"

# Opt-in: links .git/hooks/pre-commit to .githooks/pre-commit (gofmt and golangci-lint on the staged Go packages).
# It does not set core.hooksPath: a repository value would replace a global hooks path, such as a secrets scanner's, and skip it.
hooks:
	@h="$$(git rev-parse --git-common-dir)/hooks/pre-commit"; \
	if [ "$$(readlink "$$h")" = "$(CURDIR)/.githooks/pre-commit" ]; then echo "already linked: $$h"; exit 0; fi; \
	if [ -e "$$h" ] || [ -L "$$h" ]; then echo "$$h already exists and was left alone; call .githooks/pre-commit from it by hand"; exit 1; fi; \
	mkdir -p "$$(dirname "$$h")" && ln -s "$(CURDIR)/.githooks/pre-commit" "$$h" && echo "linked $$h"

# End-to-end checks against a live stack of its own (compose project uc1-e2e): the offline first start, KEV precedence, an EPSS
# outage, the model-down and poison drills with replay-dlq, live mode with NVD unreachable, and your own repository (e2e/).
# Not in CI: it needs the model on the host's Ollama with an 8192-token context, and Docker with about 11 GiB. See e2e/e2e_test.go.
e2e:
	go test -tags e2e -count=1 -v -timeout 0 ./e2e/
