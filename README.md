# CVE exposure triage

New CVEs arrive faster than a security team can read them, and most do not touch the software it runs. This stack reads new and changed CVEs from NVD and CISA's known-exploited (KEV) list, keeps the ones that could touch your software, and has a small local model read each advisory and say what is affected. Fixed rules bound the priority the model may give, so a wrong answer cannot hide an exploited flaw in a product you run.

It is for the people who patch: results land in Postgres and on a board, each with its evidence quotes, and each P1 is posted to a webhook.

## Quickstart

Needs Docker, `docker-compose` (or `docker compose`) and `make`. No `.env`, no API key and no Go are needed (Go is only for developing it).

- **Memory: 11 GiB for Docker's VM.** The memory caps of the services that keep running add up to 10,588 MiB (ollama 7g, redpanda 1500m, postgres and connect 512m each, the two workers and the API 256m each, the webhook stand-in 128m). `make up` and `make up-offline` refuse to start when Docker reports less, and print the command to raise it.
- **Disk: about 14.8 GB** (images 8.0 GB, the model 6.6 GB, topics and Postgres the rest). `make clean` frees it.

```sh
colima start --memory 11            # or Resources > Memory in Docker Desktop
git clone https://github.com/Stuti-Agarwal/redpanda-takehome-assessment.git && cd redpanda-takehome-assessment
make try                            # replays 11 recorded CVEs, one per routing path (seed/README.md), and checks the result
# then open http://127.0.0.1:8080/
```

- The first start downloads the model once (about 6.6 GB: about 9 minutes at 12 MB/s); later starts reuse the `ollama-models` volume. `docker-compose logs -f model-pull` shows the download.
- On the bundled CPU model, the default, the first P1 card (`CVE-2025-59718`, FortiOS, exploited, a version we run) appeared 14 min 33 s after `up`, and the first row of any priority at 6 min 35 s (measured 14 December 2026, colima with 6 CPUs and 11 GiB, model already on disk). With the host's Ollama on a Mac GPU (below) the first P1 came 172 s after `up`.
- Click the card: the detail page shows each evidence quote with its source, and the rule that made it P1: exploited and ours.
- `make try` is `make up-offline` plus a check: it prints a progress line each minute, then the table, and ends with `ok` once every CVE the lanes sent to a worker has a row, nothing was dead-lettered and `CVE-2025-59718` is P1. Ctrl-C stops the waiting, not the stack; `make drill-demo` runs the check again on a running stack.
- Six of the eleven CVEs are ignored by rule and never reach the board. `make drill-status` shows the lane backlog while you wait.
- `make up` polls the live NVD API instead, starting two hours back, with no API key. `make down` stops; `make clean` also deletes the data and the model.

## Set up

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
4. **Your alert receiver:** set `ALERT_WEBHOOK_URL` in `.env`. Each CVE that becomes P1 is POSTed as `{"text": …, "cve_id": …, "idempotency_key": "<cve>/<topic>/<partition>/<offset>"}` (the worker's input record, so a replay after a crash posts the same key). The secret goes in the URL, as Slack and Teams webhooks carry it.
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
| Lane backlog | `TriageLaneBacklog` | `make drill-status`. Point `LLM_BASE_URL` at a faster endpoint. `LLM_MAX_CONCURRENCY` helps only up to the lane's 3 partitions (one record at a time per partition); past that, add partitions and worker replicas. `dev/topics.sh` sets the 3 only when it creates the topic |
| Lane stalled | `TriageLaneStalled` | Check the worker log for fetch or commit errors, then restart the worker: it resumes from its committed offset |
| Worker down | `TriageWorkerDown` | `make ps`; `docker-compose logs worker-priority` (or `worker-standard`) names the setting to fix |
| Dead letters | `TriageDeadLetters`, `ResultsDeadLettered`, `AnswersDeadLettered` | Read `triage.dlq` (command below), fix by its `dlq-error` header, then `make replay-dlq` |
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
3. **Triage** (Go, `worker-priority` and `worker-standard`, one per lane). Route (is this about something we run?), extract (affected and fixed versions, preconditions, each with a quote), check every quote against the sources, then decide a priority inside the rule bounds. Writes `triage.results`, P1s to `triage.alerts`, failures to `triage.dlq`, and each new same-package, breaking-change or release-notes answer to `triage.answers`. A worker keeps these answers in memory and, on a miss, reads the `answer_cache` table, so every replica reuses them; the key holds the model and the prompt version, so a new one asks again.
4. **Store and alert** (Connect, `sink_results.yaml`, `sink_alerts.yaml`, `sink_answers.yaml`). Writes each result to Postgres unless it is older than the stored one; posts each new P1 to the webhook; upserts each answer into `answer_cache`.
5. **Serve** (Go, `api`). The board and the JSON API read Postgres; on a card in review, a reviewer sets the priority (P1 to P4) or ignores the CVE, and the history records the call.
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

**Reviewed labels** (14 December 2026, `gemma4:e4b-it-q4_K_M` on the host's Ollama at an 8,192-token context, reasoning off, the 102 rows, the recorded advisory pages):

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

Limits: each figure is a single run, on 102 rows, with labels from one reviewer. No hosted endpoint was scored: no key was available. The failure drills test the pipeline's behaviour, not the model's answers.

The 51 held-out test rows are not scored while prompts still change; they are scored once, when the prompts are frozen.

### Burst test

20 December 2026, colima with 6 CPUs and 11 GiB, a stand-in OpenAI-compatible model that answered every step at once and validly, NVD offline, no EPSS or advisory fetches. It measures the pipeline around the model, not the model. Records split 45% priority lane, 45% standard, 10% ignored by rule. The harness is not in the repo.

| CVEs | Workers (priority + standard) | Priority lane empty | All rows landed | Overall |
|---|---|---|---|---|
| 2,000 | 1 + 1, API under load at the same time | 11.5 s | 25.2 s | 71 rec/s |
| 5,000 | 1 + 1 | 13.4 s (168 rec/s on that lane) | 33.8 s | 133 rec/s |
| 5,000 | 2 + 1 | 18.1 s | 37.9 s | 119 rec/s |
| 5,000 | priority scaled 2 → 1 → 2 during the run | 17.8 s | 33.0 s | 137 rec/s |

- Nothing lost or duplicated: in every run the rows in Postgres equal the records sent to the lanes, with 0 dead letters and 0 restarts or OOM kills. The webhook got 1,734 posts for 1,734 P1 rows, with 1,734 distinct idempotency keys. Scaling during a run grew `triage.results` by exactly 4,500. Workers used about 12 MiB of their 256 MiB.
- A lane runs at most 3 records at once, one per partition (`dev/topics.sh`). With the model at 1 s per call, a lane made 3 calls/s even at `LLM_MAX_CONCURRENCY=16`. More partitions and workers raise that; more concurrency does not.
- A second priority worker was slower (about 125 against 168 rec/s): 3 partitions split 2 and 1. One run each, so partly noise.
- With an instant model the handler took about 2.2 ms per record, but a record took about 18 ms per partition. The rest is likely the produce and commit per record (inferred, not profiled); the `shortcut:` in `internal/kafka/consumer.go` names batching commits per poll.
- Postgres is shared with the API. At 16 concurrent clients, 0 errors: about 1,700 req/s with p95 10 to 19 ms on a quiet pipeline (15k rows), about 640 req/s with p95 up to 82 ms during a drain. Heavy reads took Postgres to 532% CPU and cut the priority lane from 168 to 79 rec/s.

Not covered: a real model, the EPSS and fetch paths, the repair, review and failure paths. One run per setup; CPU sampled about every 10 s.

## Tradeoffs

**One classification call, or a multi-step loop: a multi-step loop.** A loop with route -> extract -> decide, with each answer guarded in code and AI steps validated by an exact quote from the source. Each step only sees the most relevant information to block hallucination and contradiction from lesser weighted sources. With the 4B model there was a significant accuracy drop. I would pick the alternative single-step route with a hosted model large enough to hold the whole task, where calls are billed and latency matters. Sources: the 10 December 2026 run on 43 dev rows (commit 7416c10; 58% exact priority for the loop against 46% for one call), `internal/triage/pipeline.go` (`Run`), `single.go` (`runSingle`, `comparePriority`) and the hard bounds in `decide.go` (`Bounds`).

**Cost control: filter in Connect, or batch/gate on confidence: filter first and then gate.** Connect routes every CVE by fixed rules through the inventory, KEV, EPSS, and then OSV. CVEs that match nothing go to the ignored topic and never go to the model. I did not batch several CVEs into one prompt: one bad item spoils the answer, and the 8,192-token context does not hold several advisories. A calibrated confidence threshold would win once a few hundred reviewer verdicts exist to fit it on. Sources: the lane rules in `connect/streams/enrich_route.yaml:161-176`, the context and page budget in `.env.example` (`OLLAMA_CONTEXT_LENGTH`, `FETCH_MAX_CHARS`), and `db/migrations/0003_drop_confidence.sql`, which removed the uncalibrated score.

### What surprised me, and what would fail first in production

The NVD feed does not only have newer CVEs, which is why routing has an age rule. In Bloblang I expected `range(0, 178, 100)` to give `[0, 100]`: a full page of 100, then a partial page of 78, but it gives `[0]`. The implementation sizes the list by whole division and drops the remainder. Every request succeeded, so there was no error and no log line, and then it saved the cursor past the whole window. The next poll started after it, so those 78 records were never read, even on retry. Sources: `range` in the Benthos source (`internal/bloblang/query/functions.go:520`, `(stop-start)/step`) and the replacement `while` loop in `connect/streams/ingest_nvd.yaml:113-131`, tested in `connect/tests/ingest_nvd_test.yaml`.

Additionally, the model setup is the biggest bottleneck currently. The bundled CPU model processes 305 to 612 CVEs a day (141 to 283 s per CVE, see Limits). So the heavier traffic days like cyber week (following the Microsoft outage and government site being hacked) could cause delays, with over 2000 CVEs per day being reported. On that model both lanes share one call at a time and the priority lane goes first, so the priority CVEs get processed within the day only while they stay under that rate, and the standard lane would fall back and cause age alerts. At the host Ollama speed of the eval (16.5 to 24.2 s per CVE, about 3,570 to 5,240 a day), both lanes keep up with 2,000. Would need to increase model partitions and/or batch requests to scale.

### Why this matters for Redpanda's customers

A platform security team gets 100s of new CVEs a day; this helps teams sort through them to focus on CVEs that actually affect the software they run, with a reachability analysis for Go services. The rules are built so that this case is never decided by the model alone; anything uncertain goes to a person.

### Why Redpanda

The model is the slow part, at minutes per CVE on a CPU, and the feeds arrive in bursts. So the design puts Redpanda between them and lets the topics carry every delivery guarantee:

- **A model outage is a wait, not a loss.** Connect never calls the model; it writes the lanes, which never expire (`dev/topics.sh`). When the model is slow or down, CVEs queue in `cve.priority` and `cve.standard`, and the lane-age alert fires once one has waited more than a day.
- **A crash loses nothing.** A worker commits an offset only after Redpanda has acknowledged every output at `acks=all` (`internal/kafka/client.go`, `internal/kafka/consumer.go`), so a crash replays at most the records in flight.
- **The topics are the state.** `cve.raw` and `triage.results` are compacted, so Redpanda keeps the latest record per CVE. `make reroute`, `make retriage-all` and the Postgres sink rebuild from them.
- **The broker stamps versions.** `cve.raw` uses `LogAppendTime`, so the broker, not each pipeline that writes there, sets the time the results sink guards on, and a replay or a duplicate cannot overwrite a newer result. The time comes from the partition leader's own clock, and Redpanda does not keep it increasing: with several brokers, a leader change to one whose clock is behind can make a newer record look older, and the sink skips it (logged and counted in `triage_results_skipped`). The demo runs one broker, so it cannot happen there.
- **Lag schedules the work.** The standard worker waits while the priority consumer group has lag (`internal/kafka/precedence.go`), and the alerts read the same lag (`ops/alerts.yml`).
- **Failures stay readable.** A record that cannot be processed goes to `triage.dlq` with its cause, source topic and offset in headers (`internal/kafka/dlq.go`), and `make replay-dlq` sends it back.

What Redpanda adds over any Kafka-API broker is operational. It is one binary with no ZooKeeper or KRaft controllers to run, each partition is a Raft group, and by default `acks=all` returns only once a majority of replicas has written the record to disk, and `rpk` creates and checks the topics. The demo stack gives up the disk part: `--mode=dev-container` (`docker-compose.yml`) bypasses fsync and turns on write caching, so a broker crash there can lose records it has already acknowledged. A production broker runs without that mode. That is what lets the whole stack run on a laptop, with the broker capped at 1,500 MiB beside a 7 GiB model. The clients use only the Kafka API (franz-go in the workers, Connect's `redpanda` input and output), so the design would run on a Kafka cluster with only `dev/topics.sh` and the `rpk` commands rewritten.

Not used yet, and where each would go: Schema Registry for the topic contracts; Redpanda Console to show the lanes and their lag; tiered storage (an enterprise feature) so the never-expiring lanes do not fill the broker's disk; and three replicas with TLS and SASL in production.

## Design decisions

- **Rules bound the model.** Exploited and ours is P1, even when the versions say we run a fixed one, and then a person checks it; not ours, or fixed and not exploited, is P4. Otherwise a P1 needs a call path from our code, so advisory text alone tops out at P2; ours but not in the configuration the attack needs is at most P3; template and dev-only code is at most P2 and test-only code at most P3. Inside those bounds the model picks; when it fails, severity and EPSS pick.
- **Who writes the sink: Connect.** The worker only publishes results to a single topic, and Connect does the Postgres upsert and the webhook. Retries, dead letters and replay are then handled once, in config, while the worker keeps a read-only database role. The cost is a short lag before the table catches up, and it fails safe: at worst an extra model call or a repeated alert. Would implement the alternate if the row must be committed in the same transaction as other state the service owns, or when a reader must see the result the moment triage finishes.
- **One topic with a label, or a topic per label:** a topic per lane on the way in, as each gets processed separately with its own workers, and a single topic with a status field on the way out, as every result has the same schema and the same sink.
- **Single model call or separate steps:** several checked steps fit a small local model; the route step can stop a CVE before the two costly calls, and the decide step sees only validated facts, so an advisory page can't argue for a priority. One call wins with a hosted model big enough to handle the whole task.
- **Worker on a topic, or a service called directly:** the worker consumes topics. Connect never calls it; a model outage then only builds up lag, nothing is lost, and the Connect pipeline is never held up. Connect calling the model inside a `branch` would win only for one fast call, where one config file with no second service matters more.
- **Retry invalid output in the service, or dead-letter it:** both, split by cause. Invalid model output is repaired in the service and, if still unusable, becomes a normal result with status `extraction_failed` and a rule-based priority. A failed dependency is retried with backoff. Only a record that cannot be parsed, or one that keeps failing while its dependencies are up, goes to the DLQ.
- **Cost control: filter in Connect, batch, or gate on confidence:** filter in Connect first, then confidence gating in the worker. No batching of model calls.
- **Named checks, not a confidence score.** A result is `published` when every check passes and goes to `review` when one fails or a rule asks a person to confirm. The card says which.
- **Postgres sink with a version guard.** A result is kept only if it is not older than the stored one, so replays and reruns cannot overwrite newer work.
- **Local model by default.** Graders run it with no API keys; a hosted endpoint is one `.env` away.

**Limits**

- **The model is the bottleneck.** One bundled CPU model slot took 141 to 283 s per CVE, so it serves 305 to 612 CVEs a day. Past that the lanes queue in Redpanda and nothing is lost; the lane-age alert fires when a record has waited more than a day.
- **Then the partitions.** Bundled Ollama serves one call at a time, so both lanes together make one model call at a time. On an endpoint that serves calls in parallel, each lane's worker runs up to `LLM_MAX_CONCURRENCY` calls (default 1), at most 3, one per partition of its lane. More partitions and a parallel endpoint come first; worker replicas already share their model answers through `answer_cache`.
- **Strict precedence assumes one call at a time.** `YIELD_TO_GROUP_ID` (set on the standard worker) holds standard's calls while the priority lane has records left. On an endpoint with more parallel slots than priority's maximum calls in flight (the smaller of priority's partitions and its workers × `LLM_MAX_CONCURRENCY`) plus one, unset it, so standard is not held back for nothing.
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
| `scripts/` | `try.sh` (`make try`: the offline demo and a check that it worked), `drills.sh` (failure drills and the demo check), `preflight.sh` (the memory check), `model-pull.sh`. |
| `e2e/` | End-to-end tests behind `make e2e`. |
| `dev/` | `topics.sh` (topic setup) and the webhook stand-in. |
| `.githooks/`, `.github/workflows/` | The opt-in pre-commit hook (`make hooks`); CI. |
