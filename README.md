# CVE exposure triage

New CVEs arrive faster than a security team can read them, and most do not touch the software it runs. This stack reads new and changed CVEs from NVD and CISA's known-exploited (KEV) list, keeps the ones that could touch your software, and has a small local model read each advisory and say what is affected. Fixed rules bound the priority the model may give, so a wrong answer cannot hide an exploited flaw in a product you run.

It is for the people who patch: results land in Postgres and on a board, each with its evidence quotes, and each P1 is posted to a webhook.

## Quickstart

Needs Docker with 11 GiB of memory for its VM, `docker-compose` (or `docker compose`) and `make`. No `.env` and no API key are needed.

```sh
colima start --memory 11            # or Resources > Memory in Docker Desktop
git clone https://github.com/Stuti-Agarwal/redpanda-takehome-assessment.git && cd redpanda-takehome-assessment
make up-offline                     # replays 11 recorded CVEs, one per routing path (seed/README.md)
# then open http://127.0.0.1:8080/
```

- The first start downloads the model once (about 6.6 GB: about 9 minutes at 12 MB/s); later starts reuse the `ollama-models` volume. `docker-compose logs -f model-pull` shows the download.
- On the bundled CPU model, the default, the first P1 card (`CVE-2025-59718`, FortiOS, exploited, a version we run) appeared 14 min 33 s after `up`, and the first row of any priority at 6 min 35 s (measured 14 December 2026, colima with 6 CPUs and 11 GiB, model already on disk). With the host's Ollama on a Mac GPU (below) the first P1 came 172 s after `up`.
- Click the card: the detail page shows each evidence quote with its source, and the rule that made it P1: exploited and ours.
- Six of the eleven CVEs are ignored by rule and never reach the board. `make drill-status` shows the lane backlog while you wait.
- `make up` polls the live NVD API instead, starting two hours back, with no API key. `make down` stops; `make clean` also deletes the data and the model.

## Start up

### Prerequisites

- **Memory: 11 GiB for Docker's VM.** The memory caps of the services that keep running add up to 10,588 MiB (ollama 7g, redpanda 1500m, postgres and connect 512m each, the two workers and the API 256m each, the webhook stand-in 128m). `make up` and `make up-offline` refuse to start when Docker reports less, and print the command to raise it.
- **Disk: about 14.8 GB** (images 8.0 GB, the model 6.6 GB, topics and Postgres the rest). `make clean` frees it.
- Go is not needed to run the stack, only to develop it.

### Which model server

| Setup | How |
|---|---|
| Bundled Ollama (default) | Nothing to set. `LLM_MODEL=gemma4:e4b-it-q4_K_M-text` runs on CPU inside the Docker VM. Leave `LLM_MAX_CONCURRENCY` at 1: Ollama serves one call at a time. |
| The host's Ollama (the GPU on a Mac) | `ollama pull gemma4:e4b-it-q4_K_M`, run `OLLAMA_CONTEXT_LENGTH=8192 ollama serve`, and put four lines in a new `.env`: `LLM_BASE_URL=http://host.docker.internal:11434/v1`, `LLM_MODEL=gemma4:e4b-it-q4_K_M`, `LLM_FALLBACK_URL=http://ollama:11434/v1`, `LLM_FALLBACK_MODEL=gemma4:e4b-it-q4_K_M-text`. Each worker uses the host when it lists the model, else the bundled server. On Linux, also give both workers `extra_hosts: ["host.docker.internal:host-gateway"]` in `docker-compose.override.yml`. |
| A hosted model, one call | `TRIAGE_MODE=single` replaces the route, extract and decide calls with one call, checked in code the same way. Any OpenAI-compatible endpoint works; no model is named here on purpose. For an endpoint that refuses `max_tokens` or a temperature, add `LLM_MAX_TOKENS_FIELD=max_completion_tokens` or `LLM_OMIT_TEMPERATURE=true`. |

```sh
TRIAGE_MODE=single LLM_BASE_URL=https://<endpoint>/v1 LLM_API_KEY=<key> LLM_MODEL=<model> \
  LLM_REASONING_EFFORT=omit LLM_MAX_CONCURRENCY=4 LLM_MIN_CONTEXT=0 make up-offline
```

`.env.example` lists every setting compose passes, with its default.

### Use it on your own software

Out of the box it triages for a sample company: `seed/infrastructure.json` and the manifests in `seed/sample-repo/`. Leave those as they are (the tests and eval labels read them) and add your own under `seed/`:

1. **Declared assets** in a file such as `seed/my-assets.json`, same format (`seed/README.md` explains `notes` and `aliases`). Each asset needs `name`, `product` and the exact version you run; `vendor` narrows the match. Use the names NVD records use.
   ```json
   { "assets": [ { "name": "edge-fw-01", "vendor": "Palo Alto Networks", "product": "PAN-OS", "version": "11.1.2",
                   "notes": { "internet_facing": "yes" } } ] }
   ```
2. **Your code:** a checkout such as `seed/my-repo/`. Several repositories need `make repo-graph`, which reads `seed/repos.json`.
3. **An override** that points the `inventory` service at them (add `"-sbom", "/seed/<file>.cdx.json"` for an SBOM):
   ```yaml
   # docker-compose.override.yml
   services:
     inventory:
       command: ["inventory", "-repo", "/seed/my-repo", "-merge", "/seed/my-assets.json", "-out", "/gen/inventory.json"]
   ```
4. **Your alert receiver:** set `ALERT_WEBHOOK_URL` in `.env`. Each CVE that becomes P1 is POSTed as `{"text": …, "cve_id": …, "idempotency_key": "<cve>/<triaged_at>"}`. The secret goes in the URL, as Slack and Teams webhooks carry it.
5. `make up` (not `make up-offline`: its recorded CVEs were chosen for the sample). After you change the inventory on a running stack, run `make reroute`.

With Go on the host, `make repo-check SAMPLE_REPO=seed/my-repo ASSETS=seed/my-assets.json SBOM= IMAGE=<image>` also adds reachability and OSV. It sends package names and versions to api.osv.dev: put private name patterns in `seed/osv_skip.json` first, or set `OSV_OFFLINE=1`.

### The board

http://127.0.0.1:8080/ has three columns: **P1**, **P2: patch this cycle** and **Needs review**. A card shows the CVE, its priority, an `exploited` tag when it is on KEV, the assets it may affect, the fix version when known, the rationale and, for a review, why a person must look. The same data is JSON at `/api/cves` (filters `priority`, `status`, `since`, `limit`) and `/api/cves/<CVE id>`.

### Operating it

Workers export metrics on `worker-priority:9100/metrics` and `worker-standard:9100/metrics`, Connect on `connect:4195/metrics`; the Go services also serve `/healthz` (alive) and `/readyz` (dependencies answer) on their ops port. None is published outside the compose network. `ops/alerts.yml` holds the alert rules; run a Prometheus with them beside the stack:

```sh
docker-compose -f docker-compose.yml -f ops/prometheus.compose.yml up -d prometheus   # then http://127.0.0.1:9090/alerts
```

Each rule's `runbook` names its row here.

| Failure | Alert | What to do |
|---|---|---|
| Model down | `TriageModelDown` | Check `LLM_BASE_URL` (bundled: `docker-compose logs ollama`). Records wait in their lane and resume by themselves |
| Lane backlog | `TriageLaneBacklog` | `make drill-status`. Point `LLM_BASE_URL` at a faster endpoint, or raise `LLM_MAX_CONCURRENCY` if it serves calls in parallel |
| Lane stalled | `TriageLaneStalled` | Check the worker log for fetch or commit errors, then restart the worker: it resumes from its committed offset |
| Worker down | `TriageWorkerDown` | `make ps`; `docker-compose logs worker-priority` (or `worker-standard`) names the setting to fix |
| Dead letters | `TriageDeadLetters`, `ResultsDeadLettered` | Read `triage.dlq` (command below), fix by its `dlq-error` header, then `make replay-dlq` |
| Connect down | `ConnectDown` | `docker-compose logs connect`, then `docker-compose up -d connect`. Consumer groups and the NVD cursor resume; nothing is lost |
| P1 alert rejected | `P1AlertRejected` | Fix the payload or receiver, `docker-compose up -d connect`, then `make replay-dlq` within the 14 days `triage.dlq` keeps |
| P1 alerts held | `P1AlertsHeld` | Fix the URL or receiver; held alerts post by themselves once it answers. `docker-compose logs webhook` shows what the stand-in received |
| Stuck KEV rerun | `KEVRerunStopped`, `KEVRerunCountFailing` | `make drill-status` lists them. Fix the cause, then `make retriage-all` |
| Stale inventory | `TriageInventoryReloadFailed` | The worker log says why the reload failed. Fix the files, then re-run `graph-load` |
| NVD outage | `NVDPollFailing` | Nothing is lost: each poll retries the same window. If it persists, check `NVD_URL` from the Connect container |
| EPSS outage | `EPSSLookupFailing` | Check `EPSS_URL`; once back, `make reroute` |
| KEV feed outage | `KEVFetchFailing` | The next good run heals it. Check `KEV_URL` |
| KEV entry without a CVE id | `KEVInvalidIDs` | CISA's data; the next valid snapshot heals it |
| KEV entry withdrawn | `KEVWithdrawn`, `KEVWithdrawnCountFailing` | Check the CVE on CISA's catalogue, delete its `kev` row, then `make retriage-all` |
| Record routing could not process | `EnrichRecordErrors` | The connect log says "could not enrich <CVE>". Fix the cause, then `make reroute` |

| Command | What it does |
|---|---|
| `make ps` / `make logs` | Every service and its health; follow all logs |
| `make drill-status` | Records per topic, backlog per lane, rows by status, lane CVEs with no row |
| `docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'` | Read the dead letters and their causes |
| `make replay-dlq` / `make reroute` / `make retriage-all` | Replay dead letters; re-route stored CVEs after an inventory change; re-triage after a prompt change. None runs on a schedule |
| `make drill-<name>` | Break one thing and print expected against seen (`scripts/drills.sh`): `status`, `worker-kill`, `connect-kill`, `postgres-down`, `redpanda-restart`, `model-down`, `poison`, `p1-alert`, `kev`, `ssrf`, `pprof`. On the host's Ollama, pass `MODEL_STOP=… MODEL_START=…` to `model-down` |

Dead letters by cause, schema changes and rollback, your own Prometheus, the API reference and drill recipes: [ops/RUNBOOK.md](ops/RUNBOOK.md).

### Developer workflow

Needs Go (the version in `go.mod`). `make test` runs the Go tests and the Connect unit tests; `make lint` runs gofmt, `go vet`, golangci-lint and Connect lint (`make tools` installs the pinned linter). `make e2e` runs end-to-end checks on a stack of its own. CI (`.github/workflows/ci.yml`) runs lint, tests, `govulncheck` and promtool on the alert rules; it does not run the model, the evaluation or `make e2e`.

## Architecture

```
NVD, CISA KEV ──> Redpanda Connect ──> cve.raw ──> Connect: enrich + route ──> cve.priority / cve.standard / cve.ignored
                                                                                   │
                                              Go worker: route, extract, check quotes, decide (local model)
                                                                                   │
                         board + JSON API <── Postgres <── Connect sink <── triage.results      triage.alerts ──> webhook
```

1. **Ingest** (Connect, `ingest_nvd.yaml`, `ingest_kev.yaml`). Polls NVD for records modified since its cursor and writes them to `cve.raw`; the cursor is saved only after the write. CISA's KEV list goes to `kev.events`.
2. **Enrich and route** (Connect, `enrich_route.yaml`). Looks each record up in the inventory keys, asks EPSS when needed, and sends it by fixed rules to `cve.priority`, `cve.standard` or `cve.ignored`. No model is involved.
3. **Triage** (Go, `worker-priority` and `worker-standard`, one per lane). Route (is this about something we run?), extract (affected and fixed versions, preconditions, each with a quote), check every quote against the sources, then decide a priority inside the rule bounds. Writes `triage.results`, P1s to `triage.alerts`, failures to `triage.dlq`.
4. **Store and alert** (Connect, `sink_results.yaml`, `sink_alerts.yaml`). Writes each result to Postgres unless it is older than the stored one; posts each new P1 to the webhook.
5. **Serve** (Go, `api`). The board and the JSON API read Postgres.
6. **Re-triage** (Connect, `retriage.yaml`, `kev_reruns.yaml`). When a triaged CVE is added to KEV, its stored record goes back to `cve.priority`.

One-shot services prepare a start: `topic-init`, `db-roles`, `migrate` (the schema in `db/migrations/`), `inventory` (scans the repository and assets), `graph-load` and `model-pull`.

## Evals

`eval/labels.json` holds the labelled rows; how each label was decided and checked against vendor sources, and the dev/test split, are in [`eval/README.md`](eval/README.md). The owner reviewed the labels on 14 December 2026. A priority is acceptable when it is the row's labelled `priority` or one in its `acceptable.priority` list, such as the safe hard-rule answer (P1) where the description has no version that clears a known-exploited CVE. Run `make inventory` first, then:

```sh
go run ./cmd/eval score -mode multi -model <model>                     # the whole triage on the labelled rows
go run ./cmd/eval score -mode single -model <model> -base-url https://<endpoint>/v1 -price-in <in> -price-out <out>
go run ./cmd/eval pairs -model <model>                                 # the "same package?" decider
go run ./cmd/eval breaking [-model <model>]                            # the breaking-change verdict
```

**Reviewed labels** (14 December 2026, `gemma4:e4b-it-q4_K_M` on the host's Ollama at an 8,192-token context, reasoning off, the 102 dev rows, the recorded advisory pages):

| Measure | Result |
|---|---|
| Acceptable priority | 81% (83/102) |
| Exact priority | 51% |
| Affected assets right | 91% |
| Fixed versions right | 57% |
| Published / review / extraction failed | 73 (acceptable 82%) / 28 / 1 |
| Labelled P1 that came out P1 | 7 of 8 (the eighth, CVE-2026-110264, came out P2, which the labels accept) |
| Labelled P4 that came out P1 | 5: 2 accepted by the labels; 3 not, all 3 sent to a person in review |
| Cost | 4.4 calls and 16.5 to 24.2 s per CVE |
| Repeatability | 4 runs (14 and 15 December 2026, same settings): every measure above came out the same each time; only the time per CVE moved |

**Earlier run for comparison** (same day, draft labels, older prompts): acceptable priority 84%, exact 55%, fixed versions 57%, 26 sent to review. The labels and prompts both changed, so the difference is not the review alone.

Limits: each figure is a single run, on 102 dev rows, with labels from one reviewer. No hosted endpoint was scored: no key was available. The failure drills test the pipeline's behaviour, not the model's answers.

The 51 held-out test rows are not scored while prompts still change; they are scored once, when the prompts are frozen.

## Tradeoffs

**One classification call, or a multi-step loop.** I chose a short loop: route, extract, decide, each answer checked in code, with every extracted fact backed by a quote that must appear in the source text. Decide never sees advisory text, only validated facts, so a third-party page cannot argue a CVE up to P1, and rules cap what the model may say (exploited and in our inventory is P1; text alone tops out at P2). The alternative is one call that returns class, facts and priority together. I built both behind `TRIAGE_MODE` and measured them on the same 43 dev rows (10 December 2026, `qwen3.5:4b`): one call was faster (9.0 s and 1.4 calls per CVE against 12.0 s and 4.1) but placed fewer CVEs at exactly the right priority (46% against 58%). With a 4B local model the extra calls buy accuracy. I would switch to one call with a hosted model large enough to hold the whole task, where calls are billed and latency matters. The rule checks stay either way, because single mode recomputes the priority from the validated facts and sends a disagreement to review. Sources: the brief ("put this logic in your service, not in a Connect `branch` processor"); Ollama serves one request per model at a time unless `OLLAMA_NUM_PARALLEL` is raised (https://docs.ollama.com/faq).

**Cost control: filter in Connect, batch, or gate on confidence.** I filter first and gate second. Connect routes every CVE by fixed rules: in our inventory, on CISA's exploited list (KEV), EPSS, then CVSS for a vendor match. A CVE that matches nothing goes to `cve.ignored` and never costs a model call: on the recorded sample, 35 of 60 records. Then in the worker, I replaced a confidence score with named checks. My first version had a weighted score (0.4 for quotes, 0.2 each for the model's own confidence, agreement and source; publish at 0.8), but no weight or threshold had a measurement behind it, and the model's self-reported confidence cannot be checked by code. So I removed it (migration `0003_drop_confidence.sql`). Now a result is published only when every check passes. A soft failure, such as a field with no quote, earns a second extraction, and a hard one, such as a product the publisher never lists, goes to a person. Each failure is stored with a plain-English reason. I did not batch several CVEs into one prompt: one bad item spoils the answer, and the 8,192-token context does not hold several advisories. A calibrated confidence threshold would win once a few hundred reviewer verdicts exist to fit it on, with dev and test kept apart; the 153 labelled rows here are too few. Sources: FIRST EPSS (https://www.first.org/epss/), the CISA KEV catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and Confluent on dead-letter and retry patterns (https://www.confluent.io/blog/error-handling-patterns-in-kafka/).

**Tried and removed.** The weighted confidence score (above). Connect's `dedupe` processor and a cursor written by a processor: both lose data on a crash, because they store their state before the output is acknowledged, so the cursor is now written by an output after the broker write. The deprecated `kafka_franz` input, replaced by `redpanda`.

### What surprised me, and what would fail first in production

NVD's "last modified" feed is not a feed of new CVEs: it re-touched 868 records in three hours, some first published in 2006, which is why routing has an age rule. A Bloblang `range(0, 178, 100)` returns `[0]`, so the NVD poll read one page of two, saved its cursor past 78 records, and logged nothing; only a live run with a small page size found it. Ollama's default 4,096-token context cut long advisories without an error. What fails first in production is the single model slot. The bundled CPU model takes 141 to 283 s per CVE, so 305 to 612 CVEs a day. One day of live traffic, the day after Microsoft's monthly patch batch, sent 487 of 2,245 records to the standard lane: 19 to 38 hours of model time on CPU. Nothing is lost, since the lanes keep records and the priority lane goes first, but standard results fall behind, and the lane-age alert fires after a day. The fix is a model pool with more partitions, after moving the in-process caches to Postgres.

### Why this matters for Redpanda's customers

A platform or security team gets hundreds of new CVEs a day and can patch only a few. This tells them which ones touch software they actually run and are being exploited, with the quote and source behind every answer, so they patch those first and can ignore the rest. When it is wrong, the costly failure is a missed P1: an exploited flaw in their own software left unpatched. The rules are built so that this case is never decided by the model alone, and anything uncertain goes to a person. The demo company's repository and asset list stand in for the customer's own lockfiles, SBOMs and declared appliances.

## Design decisions

- **Rules bound the model.** Exploited and ours is P1, even when the versions say we run a fixed one, and then a person checks it; not ours, or fixed and not exploited, is P4. Otherwise a P1 needs a call path from our code, so advisory text alone tops out at P2; ours but not in the configuration the attack needs is at most P3; template and dev-only code is at most P2 and test-only code at most P3. Inside those bounds the model picks; when it fails, severity and EPSS pick.
- **Several small model calls, each checked.** Route, extract, decide, with every quote checked against its source. With the local 4B model, one call per CVE was faster but gave a weaker priority (46% exact against 58%, an earlier run on older labels); `TRIAGE_MODE=single` is there for a model large enough to hold the whole task.
- **Named checks, not a confidence score.** A result is `published` when every check passes and goes to `review` when one fails or a rule asks a person to confirm. The card says which.
- **Connect does ingest, routing and sinks.** Routing is fixed rules, so an ignored CVE costs no model call. The Go worker does only what needs the model.
- **One topic per lane** (`cve.priority`, `cve.standard`, `cve.ignored`), each with its own worker and consumer group. The standard worker holds each model call while the priority lane has records left.
- **Repair, then rules, then dead-letter.** An extraction that fails its checks is sent back with the reasons up to `MAX_REPAIRS` times (default 2; one repair in `TRIAGE_MODE=single`), then stored as `extraction_failed` with the rule-based priority. An unreadable route answer leaves the asset class unknown and triage goes on; an unreadable decide answer leaves the rule-based priority. A record the model or the database refuses goes to `triage.dlq` with its cause, for `make replay-dlq` after the fix. A model outage holds records in their lane instead.
- **Postgres sink with a version guard.** A result is kept only if it is not older than the stored one, so replays and reruns cannot overwrite newer work.
- **Local model by default.** Graders run it with no API keys; a hosted endpoint is one `.env` away.

**Limits**

- **The model is the bottleneck.** One bundled CPU model slot took 141 to 283 s per CVE, so it serves 305 to 612 CVEs a day. Past that the lanes queue in Redpanda and nothing is lost; the lane-age alert fires when a record has waited more than a day.
- **Then the partitions.** Bundled Ollama serves one call at a time, so both lanes together make one model call at a time. On an endpoint that serves calls in parallel, each lane's worker runs up to `LLM_MAX_CONCURRENCY` calls (default 1), at most 3, one per partition of its lane. More partitions and a parallel endpoint come first; then the caches move to Postgres.
- Reachability covers Go only. Real pull requests were tested against a stand-in server only.
- The board and API have no login; the API is published on 127.0.0.1 only. Set the five `*_PASSWORD` values in `.env` before using a shared host.
- A failed webhook post logs `ALERT_WEBHOOK_URL` with its path: restrict who reads the connect logs.
- A secured Redpanda cluster (TLS, SASL) was not tested.

## Folder structure

| Folder | What it contains |
|---|---|
| `cmd/` | One folder per binary (`worker`, `api`, `migrate`, `eval`, `scan`). Each `main.go` only loads config and wires packages together. |
| `internal/` | All Go packages, each with a `doc.go` stating its job. Types in `cve`; pure logic in `triage` and `match`; adapters in `llm`, `fetch`, `kafka`, `store`; the manifest reader in `scan`; the dependency graph in `graph`; health, readiness, metrics and pprof in `ops`; glue in `worker` and `api`. A record's path is Connect → `kafka` → `worker` → `triage` → `llm` → the Connect sink. Off by default: `fix` (dry-run fix diffs; `FIX_MANIFEST_DIR`), `reach` (call paths; `REACH_PATH` from `make repo-check`), `osv` (OSV matches; `VULNS_PATH` from `make repo-check`); `graph` always builds the routing keys, and its multi-repository graph needs `GRAPH_PATH` from `make repo-graph`. |
| `connect/` | Redpanda Connect: `resources.yaml` (shared caches and rate limits), `streams/` (one file per pipeline), `offline/` (replays the recorded NVD sample), `tools/` (`replay_dlq.yaml` behind `make replay-dlq`, `resend.yaml` behind `make reroute` and `make retriage-all`), `tests/` (Bloblang unit tests). |
| `db/` | `migrations/`: the Postgres schema, applied by goose on every start. `roles.sh`: the database roles. |
| `eval/` | The labelled evaluation set and its notes ([`eval/README.md`](eval/README.md)). |
| `seed/` | The sample inventory, the recorded NVD sample, demo fixtures and `sample-repo/`. |
| `ops/` | `alerts.yml` and its promtool tests; `prometheus.yml` and `prometheus.compose.yml` for the opt-in Prometheus; `RUNBOOK.md` (dead letters, schema changes, your own Prometheus, API reference, drill recipes). |
| `scripts/` | `drills.sh` (failure drills), `preflight.sh` (the memory check), `model-pull.sh`. |
| `e2e/` | End-to-end tests behind `make e2e`. |
| `dev/` | `topics.sh` (topic setup) and the webhook stand-in. |
| `.githooks/`, `.github/workflows/` | The opt-in pre-commit hook (`make hooks`); CI. |
