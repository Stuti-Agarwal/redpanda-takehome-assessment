# Short aliases: demo (scan, then start with the results), up, up-offline, down, logs and ps for the compose stack; inventory and repo-check for the repository scan; test (Go and Connect unit tests) and lint (gofmt, go vet, connect lint).
# Every target is a thin wrapper over one command so the README can show either form.
# No build logic lives here that CI does not also run.

CONNECT_IMAGE ?= docker.redpanda.com/redpandadata/connect:4.122.0
COMPOSE ?= docker-compose
# Lint and test only parse the configs; the DSN and webhook URL are placeholders.
CONNECT = docker run --rm -v "$(CURDIR)/connect:/c:ro" -v "$(CURDIR)/seed:/seed:ro" \
	-e CONNECT_DSN=postgres://x:y@pg/db -e ALERT_WEBHOOK_URL=http://stub/ $(CONNECT_IMAGE)

SAMPLE_REPO ?= seed/sample-repo
SCAN = go run ./cmd/scan
# The image `make repo-check` scans. It must already be in the local Docker daemon; nothing is pulled for you.
IMAGE ?= alpine:3.14.0

.PHONY: demo demo-redpanda redpanda-repos up up-offline down clean logs ps migrate migrate-status test test-go test-connect lint replay-dlq inventory repo-check repo-graph

# The whole demo from a clean clone, with nothing but Docker and make: the three-repository graph scan
# (`make repo-graph`, run in the Go image the Dockerfile builds with, as your user so seed/graph/ stays yours),
# then the stack in offline mode with those results loaded. The scan needs the network: the Go module proxy,
# vuln.go.dev and api.osv.dev. Every run downloads its Go modules again; nothing is cached between runs.
GO_IMAGE ?= golang:1.27
IN_GO_IMAGE = docker run --rm -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/go \
	-v "$(CURDIR):/src" -w /src $(GO_IMAGE)
# What the graph scan reads and writes, its extra flags, and the checkouts fix diffs are proposed against; `make demo-redpanda` sets them all.
REPOS_CONFIG ?= seed/repos.json
GRAPH_FLAGS ?=
GRAPH_DIR ?= seed/graph
FIX_DIR ?= seed/repos
# The settings that point the stack at the scan results; `make repo-graph` prints them, `make demo` uses them.
GRAPH_ENV = INVENTORY_PATH=/$(GRAPH_DIR)/inventory.json REACH_PATH=/$(GRAPH_DIR)/reach.json VULNS_PATH=/$(GRAPH_DIR)/vulns.json GRAPH_PATH=/$(GRAPH_DIR)/scan.json FIX_MANIFEST_DIR=/$(FIX_DIR)
demo:
	@echo "==> 1/2 scanning the repositories in $(REPOS_CONFIG) into $(GRAPH_DIR)/ (in $(GO_IMAGE))"
	$(IN_GO_IMAGE) make repo-graph REPOS_CONFIG=$(REPOS_CONFIG) GRAPH_DIR=$(GRAPH_DIR) FIX_DIR=$(FIX_DIR) GRAPH_FLAGS="$(GRAPH_FLAGS)"
	@echo "==> 2/2 starting the stack offline with the graph loaded (first start downloads the model, about 3.3 GB)"
	$(GRAPH_ENV) $(MAKE) up-offline
	@echo "==> running. The workers are triaging the recorded CVEs; on the bundled CPU model that takes several minutes."
	@echo "    board:    http://127.0.0.1:$${API_PORT:-8080}/"
	@echo "    console:  http://127.0.0.1:$${CONSOLE_PORT:-8081}/  (Redpanda Console: topics, records, consumer lag)"
	@echo "    progress: make drill-status    logs: make logs    stop: make down"

# The same demo on three repositories Redpanda ships, each at its latest GitHub release on 12 December 2026:
# connect v4.123.0, console v3.15.0, and rpk (src/go/rpk) of redpanda v26.2.2. They are fetched into
# seed/redpanda-repos/ (git-ignored, 98 MB) and replayed against seed/nvd_redpanda.json; see seed/README.md
# for how its CVEs were chosen. The eval and `make demo` keep using seed/sample-repo and seed/repos.
REDPANDA_REPOS_DIR = seed/redpanda-repos
# -jobs 1: with two sources scanned at once, rpk's govulncheck was killed for memory in a 10 GiB Docker VM; one at a time it finishes.
demo-redpanda:
	$(IN_GO_IMAGE) make redpanda-repos
	$(MAKE) demo REPOS_CONFIG=seed/repos.redpanda.json GRAPH_DIR=seed/graph-redpanda FIX_DIR=$(REDPANDA_REPOS_DIR) NVD_SAMPLE_PATH=/seed/nvd_redpanda.json GRAPH_FLAGS="-jobs 1"

# pin,<repo>,<commit>,<directory or empty>: one commit of github.com/redpanda-data/<repo>, no history, in
# $(REDPANDA_REPOS_DIR)/<repo>; with a directory, only that part is checked out. A copy already at the commit is kept.
pin = d=$(REDPANDA_REPOS_DIR)/$(1); [ "$$(git -C $$d rev-parse HEAD 2>/dev/null)" = $(2) ] || { rm -rf $$d && git init -q $$d && \
	git -C $$d fetch -q --depth 1 --no-tags --filter=blob:none https://github.com/redpanda-data/$(1) $(2) && \
	$(if $(3),git -C $$d sparse-checkout set $(3) &&) git -C $$d -c core.hooksPath=/dev/null checkout -q FETCH_HEAD; }
redpanda-repos:
	$(call pin,connect,9dee29e51c79ca949876b454dc663a16b2df5789,)
	$(call pin,console,783b726d365b66ecc3b8b78f40b624a751c60a75,)
	$(call pin,redpanda,fd30e45b31e0c5e9595e530121a0896e3ddd12a3,src/go/rpk)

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

# Writes seed/inventory.json (and seed/keys.json, the lookup keys the Connect tests answer from): packages from the repository's lockfiles, its SBOM and any image scanned so far (seed/images/), plus the declared infrastructure.
# Compose builds the repository part of this file for itself at start; this copy is for reading, for lint, for the eval commands and for a stack that should also know the images.
inventory:
	$(SCAN) inventory -repo $(SAMPLE_REPO) -sbom $(SAMPLE_REPO)/billing/bom.cdx.json $(foreach f,$(wildcard seed/images/*.cdx.json),-sbom $(f)) -merge seed/infrastructure.json -out seed/inventory.json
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

# Several repositories at once: every source in seed/repos.json is scanned (inventory, call paths, OSV) into seed/graph/.
# scan.json holds one snapshot per source; inventory.json, reach.json and vulns.json are derived from it for the worker.
# A source that fails keeps its previous snapshot, marked stale. The stack loads the graph into Postgres at start (service graph-load).
repo-graph:
	$(SCAN) all -config $(REPOS_CONFIG) -out $(GRAPH_DIR) -merge seed/infrastructure.json -osv-skip seed/osv_skip.json $(GRAPH_FLAGS)
	@echo "start the stack with the results:"
	@echo "  $(GRAPH_ENV) make up-offline"
