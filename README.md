# CVE exposure triage

Reads new and changed CVEs from NVD, keeps the ones that could touch the software we run, and has a small local model read the advisory and say what is affected. Fixed rules bound the priority the model may give. Results land in Postgres and on a board.

```
NVD, CISA KEV ──> Redpanda Connect ──> cve.raw ──> Connect: enrich + route ──> cve.priority / cve.standard / cve.ignored
                                                                                   │
                                              Go worker: route, extract, check quotes, decide (local model)
                                                                                   │
                         board + JSON API <── Postgres <── Connect sink <── triage.results      triage.alerts ──> webhook
```

## Run it

Needs Docker with about 8 GB of memory for the VM (the model alone uses 5.5 GB), and `docker-compose` (or `docker compose`).

```sh
git clone git@github.com:Stuti-Agarwal/redpanda-takehome-assessment.git && cd redpanda-takehome-assessment
make up-offline        # or: NVD_OFFLINE=1 docker-compose up -d --build
open http://127.0.0.1:8080/
```

What to expect:

- **First start:** the model download (about 3.3 GB) decides it. Measured here: every service healthy 4 min 36 s after a clean start, 4 min 30 s of which was the download at 12 MB/s. Later starts take under a minute.
- **Offline mode** replays 8 recorded CVEs (`seed/nvd_demo.json`, one per routing path; see `seed/README.md`), so the run does not depend on NVD. Five of them reach the model; three are ignored by rule and never appear on the board. Offline mode also skips the catch-up that fetches recently exploited CVEs from NVD (`KEV_RECENT_DAYS`); the known-exploited list itself is still downloaded from CISA. `NVD_SAMPLE_PATH=/seed/nvd_sample.json make up-offline` replays the full 60-record recording instead. `make up` polls the live NVD API, starting two hours back.
- **Speed:** the bundled model runs on CPU inside the Docker VM. That is slow: measured on a 6-CPU VM, a model call took 40 to 165 s and a CVE took 4 to 9 minutes. The first result appears about three and a half minutes after the workers start. The board fills one CVE at a time. Measured for the demo set on 10 December 2026 with the model already downloaded: first result 2 min 51 s after the workers started, four of the five triaged CVEs on the board after 7 min 3 s. The fifth was refused by the model (prompt longer than the 8k context) and dead-lettered; with advisory text capped at `FETCH_MAX_CHARS=6000`, now the compose default, it was replayed and stored 93 s later. The full set was not timed again in one clean run after that fix.
- **Faster:** on a Mac, Docker cannot use the GPU. Run Ollama on the host (`OLLAMA_HOST=0.0.0.0 ollama serve`, `ollama pull qwen3.5:4b`) and start with `LLM_BASE_URL=http://host.docker.internal:11434/v1 LLM_MAX_CONCURRENCY=2 make up-offline`. The bundled Ollama still starts; it is simply not used. Measured the same way with the host's Ollama: five CVEs in about two and a half minutes.
- **Container health:** a worker is `healthy` while its process is alive (`/healthz`), including while it is holding records through a model or database outage; the API is `healthy` only when it can serve (`/readyz`: database and its own listener). Dependency state for a worker is on `/readyz` on its ops port.
- **No `.env` is needed.** Every setting and its default is listed in `.env.example`.

Useful commands:

| Command | What it does |
|---|---|
| `make ps` | Every service and its health |
| `make logs` | Follow all logs |
| `docker-compose logs webhook` | The P1 alerts that were sent (the default webhook is a stand-in that prints them) |
| `curl -s http://127.0.0.1:8080/api/cves` | Results as JSON |
| `make test` / `make lint` | Go and Connect unit tests; gofmt, vet and Connect lint |
| `make drill-status` | Record counts per topic, backlog per lane, rows by status, and any CVE a lane handed over that has no row |
| `make replay-dlq` | Copy every record in `triage.dlq` back to the topic it came from, once the cause is fixed |
| `make migrate` / `make migrate-status` | Apply pending schema migrations (every start already does); list each migration as applied or pending |
| `make down` / `make clean` | Stop; stop and delete the data and the downloaded model |

## Hosted model, one call

Off by default. `TRIAGE_MODE=single` replaces the route, extract and decide calls with one call that returns the class, the facts with their quotes, a priority and a rationale. It is meant for a model large enough to hold the whole task, which in practice means a hosted one. Any OpenAI-compatible endpoint works; there is no second client.

```sh
TRIAGE_MODE=single LLM_BASE_URL=https://<endpoint>/v1 LLM_API_KEY=<key> LLM_MODEL=<model> \
  LLM_REASONING_EFFORT=omit LLM_MAX_CONCURRENCY=4 make up-offline
```

- **No model is named here on purpose.** `LLM_MODEL` has no hosted default.
- **Request differences are switches, not code:** `LLM_MAX_TOKENS_FIELD=max_completion_tokens` and `LLM_OMIT_TEMPERATURE=true` for models that refuse `max_tokens` or a temperature; `LLM_REASONING_EFFORT=omit` sends no `reasoning_effort`. The key is sent as a bearer token and is replaced by `[redacted]` in the start-up log.
- **What the code checks after the call, in order** (each is recorded on the result as `guards`):
  1. `input`: every source is cut to a fixed length and wrapped in markers it cannot close.
  2. `schema`: one JSON object, a known class, a known priority, a rationale.
  3. `evidence`: every version and quote must be in the source it names (the same check multi mode uses).
  4. `inventory_match`: the publisher's products and the model's product against what we run. The model can add a match, never remove the publisher's.
  5. `hard_bounds`: exploited and ours is P1; not ours is P4; whatever the model said.
  6. `recompute_compare`: the priority is worked out again by rules from the checked facts. A model priority more than one level away goes to review at the rule priority.
  7. `confidence`: publish, or review. There is no second-opinion call in this mode.
- **On a failed check:** the answer is sent back once with the reasons. If the second answer still has rejected fields but its product is backed by the sources, it is kept with those fields cleared (the `evidence` guard records `cleaned`), and the lost fields lower the confidence. If the second answer is not valid JSON or its product is rejected, nothing the model wrote is stored: the status is `extraction_failed` and the rules set the priority.
- **Switching mode re-triages:** each mode has its own prompt version, so a result stored by one is not skipped as unchanged by the other.

Score it against the labels and get a cost from the tokens the endpoint reports (prices are yours to supply, per million tokens):

```sh
go run ./cmd/eval score -mode single -model <model> -base-url https://<endpoint>/v1 -price-in <in> -price-out <out>
```

Measured with the local 4B model on the draft labels (43 dev rows): single mode took 9.0 s and 1.4 calls per CVE against 12.0 s and 4.1 calls for multi, with the same extraction accuracy and a weaker priority (46% exact against 58%). The tables are in `docs/tradeoffs.md`.

Cost per CVE = (tokens in x price in + tokens out x price out) / 1,000,000. The same command with `-mode multi` gives the figure for the several-step loop. Not run against a hosted endpoint here: no key was available.

## Label decisions

Twelve rows in `eval/labels.json` were open questions; they were settled on 12 December 2026 from vendor sources. Rule: the primary label is the vendor-checked truth. Where the description (all the pipeline reads) has no version that clears a known-exploited CVE, the hard-rule answer (unknown, P1) stays in `acceptable`, so `priority` measures truth and `priority (acceptable)` measures the safe answer. `status` stays draft; the dev/test split is unchanged.

- **CVE-2026-111357: unknown, P1** (yes accepted, P4 no longer). Volexity: "versions up to 22.8R2.4", so our 22.7.2 is not cleared. [Volexity](https://www.volexity.com/blog/2026/10/13/a-series-of-unauthenticated-events-chained-exploitation-of-ivanti-connect-secure-zero-days/)
- **CVE-2023-34048: no, P4** (unknown, P1 still accepted). 8.0.3 is 8.0 Update 3 (8.0.3.00000-24022515), past U2. [Broadcom](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/release-notes/vcenter-server-update-and-patch-release-notes/vsphere-vcenter-server-803-release-notes.html)
- **CVE-2023-4966: no, P4** (unknown, P1 still accepted). Citrix writes release-build, so 14.1.25 is build 25, past 14.1-8.50. [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-5777)
- **CVE-2021-26855, CVE-2023-22527: unchanged**, no, P4 with P1 accepted; the text has no version. [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-26855)
- **CVE-2022-0543: not in inventory, P4** (P1 dropped). redis-cache is Redis from Redis; the flaw is only in Debian's packaging. [Debian](https://www.debian.org/security/2022/dsa-5081)
- **CVE-2026-145693: unchanged**, P4 with P1 accepted. Microsoft lists only Subscription Edition; 2019 is out of support and not evaluated. [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693)
- **Spelling: "not in inventory" is not accepted when only the name differs** (21410, 59310, 21887, 15815, 71366). On 21410 and 21887 the version then settles the label (next two lines); P4 is dropped on 59310. [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21887)
- **CVE-2024-21887: no, P4** (yes, unknown and P1 still accepted; the text says "22.x"). Ivanti's own range ends at 22.6R2 and the fixes shipped from 31 January 2024 (22.4R2.2, 22.5R1.1, 22.5R2.2); our 22.7.2 is above that range. [Ivanti](https://www.ivanti.com/blog/security-update-for-ivanti-connect-secure-and-ivanti-policy-secure-gateways)
- **CVE-2024-21410: no, P4** (yes, unknown and P1 still accepted; the text has no version). Affected is CU14 before 15.2.1544.004, and 15.2.1544.4 is the first CU14 build, so every 15.2.1544 has the fix. The fix is Extended Protection on by default; an opt-out is not in the inventory. [Microsoft build numbers](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates), [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21410)
- **`eval/labels.fable.json` keeps its own answers** on those two rows, since it is labelled from the files alone; it now accepts no, P4 and none on both.
- **CVE-2026-15815, CVE-2026-71366, CVE-2026-41840: aliases**, added on the alias branch, not here. 71366 also drops no and P4 (Red Hat's default status is affected). [Red Hat](https://access.redhat.com/security/cve/CVE-2026-71366)
- **CVE-2026-43954: unchanged**, P4 with P3 accepted. A local crash at CVSS 5.5; the rules give P4. [Red Hat](https://access.redhat.com/security/cve/CVE-2026-43954)
- **CVE-2026-15307: unknown, P3** (no and P4 dropped, bump accepted). Django says 4.2.x "may also be affected". [Django](https://docs.djangoproject.com/en/dev/releases/security/)
- **CVE-2026-126253: P2**, P1 accepted, P3 dropped. Whether OSPF runs is unknown; the fix is 7.4.13. [Fortinet](https://fortiguard.fortinet.com/psirt/FG-IR-26-267)
- **CVE-2026-42530: no, P4 on nginx-edge** (unknown, P3 accepted). F5 lists only 1.31.0 to 1.31.2; Red Hat marks the RHEL 9 nginx 1.26 stream unaffected. [Red Hat](https://access.redhat.com/security/cve/CVE-2026-42530)

## Failure drills

`scripts/drills.sh` breaks one thing at a time on the running stack and prints what it expects next to what it saw. Each drill is `make drill-<name>`. The "observed" column is one run on 10 December 2026: the compose stack on colima, both workers pointed at Ollama on the host (`qwen3.5:4b`) through a TCP proxy so the model could be taken away. On the bundled CPU model the same drills pass or fail the same way but wait much longer.

| Drill | Command | Expected | Observed |
|---|---|---|---|
| Happy path, full recorded sample (run before offline mode defaulted to the 8-record demo set and stopped fetching recent known-exploited CVEs) | `NVD_SAMPLE_PATH=/seed/nvd_sample.json make up-offline`, then `make drill-status` | Every CVE a lane hands to a worker ends as a row; board and API answer | 70 records in `cve.raw` (60 sample, 10 re-queued from the KEV list), 32 priority, 3 standard, 35 ignored. All 35 lane CVEs stored, eight of them after `make replay-dlq` (the two defects below had dead-lettered them); board 200, API 200 |
| Live NVD poll | `make up` | One poll writes what NVD lists for the window, then moves the cursor | Cursor `00:04:53Z` to `02:34:06Z`; `cve.raw` +91; NVD's own count for that window: 91; missing: 0 |
| Connect killed between the write and the cursor save | `make drill-connect-kill` (kills at once); the run here stopped Postgres during the page fetch so the save could not happen, then `kill -9` | Cursor unchanged after the crash; the window is polled again; no CVE missing; duplicates are fine | 2,601 records written (six pages of 500), cursor still `05:36:20Z` after the crash; restart wrote the 2,601 again and moved the cursor; 2,601 ids listed by NVD, 0 missing |
| Worker killed mid-record | `make drill-worker-kill` | The unfinished records are processed again; no dead letters; one row per CVE | Killed with 3 records unfinished; after restart results 49 to 52, rows 44 to 47, dead letters unchanged |
| Model unreachable | `make drill-model-down` | Breaker opens; records wait in the lane; dead-letter count does not move; work resumes by itself | Breaker open within 1 s; for 90 s results stayed at 14 and dead letters at 8; breaker closed 1 s after the model came back and results grew again |
| Model endpoint answers 401/403 | start a worker with a refused `LLM_BASE_URL` | Same as an outage: held, not dead-lettered | Before the fix: 6 records dead-lettered in seconds. After: 45 s of 403 answers, breaker open, dead letters unchanged |
| Postgres stopped for 30 s | `make drill-postgres-down` | API not ready, then ready; workers hold records; sink catches up; nothing lost | API `not-ready`, board 500; a record that arrived during the outage waited (lag 1) and was stored 12 s after the database returned; dead letters unchanged. Before the fix the same record was dead-lettered after three quick retries |
| Redpanda restarted | `make drill-redpanda-restart` | Connect and workers reconnect with no manual step | A record written after the restart became a row; dead letters unchanged |
| Poison records | `make drill-poison` | Malformed input and malformed result both land in `triage.dlq` with the reason; the good result after them is stored | Dead letters 8 to 10; `dlq-error=decode record: invalid character ...` with source topic, partition and offset; `dlq-error=... result does not match the triage schema`; the good row was stored |
| Exploited flaw in a product we run | `make drill-p1-alert` | P1; one alert at the webhook; the same record again makes no model call; a changed record is re-triaged with no second alert; an older version never overwrites | `P1 published`, upgrade 7.4.4 to 7.4.7, 1 alert. Repeat: model calls 120 to 120, skipped 0 to 1. Changed record: version 4 to 6, still 1 alert. A version 0 result reached `triage.results`; the row stayed at 6 |
| CVE added to the KEV list after triage | `make drill-kev` | Fetched from NVD again, re-triaged with `kev=true` and reason `kev_added` | `CVE-2026-104881`: `P4 review version=0 kev=false` to `P1 review version=7 kev=true`, reason `kev_added`, 1 alert, in 52 s |
| Internal address in a reference URL | `make drill-ssrf` | Refused at connect time and logged; the CVE is still triaged | `https://169.254.169.254/latest/meta-data/ -> destination not allowed`, same for `localhost` (`::1`); row `P3 published`, 0 pages read |
| Standard lane | part of the happy path | `worker-standard` consumes `cve.standard` | It triaged all its records, e.g. `CVE-2026-125160 P4 published`, 4 model calls, 71 s |
| Profiler | `PPROF_ENABLED=true`, then `make drill-pprof` | Profiles on the ops port inside the network only | Heap profile 10,418 bytes from `worker-priority:9100`; published API port answers 404 for `/debug/pprof/`; port 9100 unreachable from the host |

The model drill stops the bundled Ollama by default. To take away another endpoint, pass the two commands: `MODEL_STOP="docker stop my-proxy" MODEL_START="docker start my-proxy" make drill-model-down`.

## Schema migrations

The schema is versioned with [goose](https://github.com/pressly/goose) (used as a Go library, so the version is pinned in `go.mod` and no extra image is pulled). The files are in `db/migrations`, are compiled into the image, and are applied by the one-shot `migrate` service on every start. Starting with nothing pending is a no-op.

- **To change the schema:** add the next numbered file, for example `db/migrations/0002_add_index.sql`, with a `-- +goose Up` and a `-- +goose Down` part. Never edit a file that has been applied. Then `make up` (or `docker-compose build api && make migrate` on a running stack). `make migrate-status` shows what is applied.
- **Roll back one step:** `docker-compose run --rm migrate down`. Rolling back the first migration drops every table and its data; that is what "down" means for the file that creates them.
- **Who may change the schema:** only the `migrator` role, which owns it and is neither a superuser nor able to create roles. `connect_rw` can read and write rows; `worker_ro` and `api_ro` can only read. None of the three can create, alter or drop anything.
- **Where roles and grants live:** roles and passwords are cluster-wide and secret, so `db/roles.sh` creates them from the environment on every start, as the superuser. Grants name tables, so they are in the migrations and change with the tables.
- **A data volume from before migrations existed** is adopted on the next start: `db-roles` hands the existing tables to `migrator`, and the first migration, whose statements are all "if not exists", records version 1 and leaves the rows alone.
- **Limit:** a migration runs while the old services are stopped, because compose starts them after it. Under an orchestrator that rolls services one at a time, each migration must also work with the previous version of the code.

## Services

| Service | Job | Reads | Writes |
|---|---|---|---|
| `redpanda` | Broker | | |
| `topic-init` | Creates the topics, then exits | | |
| `postgres` | Results, history, KEV list, NVD cursor | | |
| `db-roles` | Creates the four database roles and sets their passwords, then exits. The only thing that connects as the superuser | | Postgres roles |
| `migrate` | Applies pending schema migrations with goose as the `migrator` role, then exits. Connect, the workers and the API wait for it | `db/migrations` | Postgres schema |
| `ollama`, `model-pull` | Local model server; downloads the model once, then exits | | |
| `connect` | Six pipelines in streams mode: NVD and KEV ingest, enrich and route, re-triage, results sink, alerts sink | NVD, KEV, EPSS, topics | topics, Postgres, webhook |
| `worker-priority`, `worker-standard` | The model workflow, one process per lane | `cve.priority` / `cve.standard` | `triage.results`, `triage.alerts`, `triage.dlq` |
| `api` | Board and JSON API, read-only | Postgres | |
| `webhook` | Stand-in alert receiver | | its log |

## Topics

| Topic | Partitions | Kept | Holds |
|---|---|---|---|
| `cve.raw` | 12 | compacted | Latest NVD record per CVE |
| `cve.priority`, `cve.standard` | 3 | 7 days | Work for the model. Three, because the model is the limit, not the broker |
| `cve.ignored` | 12 | 30 days | Records the rules skipped, for audit |
| `kev.events` | 12 | compacted | CISA known-exploited entries |
| `triage.results` | 12 | compacted | Latest result per CVE |
| `triage.alerts` | 12 | 3 days | A record each time a CVE becomes P1 |
| `triage.dlq` | 12 | 14 days | Records that failed, with the reason in headers |

## Write-up

_These three sections are written by the author._

### Two tradeoffs

_(placeholder; raw notes are in `docs/tradeoffs.md`)_

### What surprised me, and what would fail first in production

_(placeholder)_

### Why this matters for Redpanda's customers

_(placeholder)_

## Repository layout

| Folder | What it contains |
|---|---|
| `cmd/` | One folder per binary (`worker`, `api`, `migrate`, `eval`). Each `main.go` only loads config and wires packages together. |
| `internal/` | All Go packages. Each has a `doc.go` stating its single job. Types in `cve`; pure logic in `triage` and `match`; one adapter per external system in `llm`, `fetch`, `kafka`, `store`; shared plumbing in `config`, `ops`, `retry`; glue in `worker` and `api`. |
| `internal/ops` | Health (`/healthz`: the process is alive), readiness (`/readyz`: its dependencies answer), metrics and (with `PPROF_ENABLED=true`) Go's profiler, all on the internal ops port only. Grab a CPU profile with `go tool pprof "http://127.0.0.1:<ops port>/debug/pprof/profile?seconds=20"`; `heap`, `goroutine`, `block` and `mutex` are under the same path. |
| `connect/` | Redpanda Connect configuration. `resources.yaml` holds shared caches and rate limits. |
| `connect/streams/` | One file per pipeline: two ingest pipelines, enrich-and-route, re-triage and two sinks. Run together in streams mode. |
| `connect/offline/` | Replacement ingest pipeline that replays the recorded NVD sample when NVD is unreachable. |
| `connect/tools/` | One-shot Connect configs that are not streams: `replay_dlq.yaml`, behind `make replay-dlq`. |
| `scripts/` | `drills.sh`, the failure drills; `lib.sh`, its helpers; `fixtures/`, two made-up CVE records the drills send. |
| `connect/tests/` | Unit tests for the Bloblang mappings. |
| `db/` | `migrations/`: the versioned Postgres schema (tables, history trigger, grants), applied by goose on every start. `roles.sh`: the four database roles and their passwords. |
| `eval/` | The labelled evaluation set (`labels.json`, a draft until its status says reviewed) and a second, model-made set (`labels.fable.json`). Scored with `go run ./cmd/eval score`. |
| `seed/` | Data shipped with the repo: the software inventory, a recorded NVD sample for offline runs and the demo fixtures. |
| `.github/workflows/` | CI: vet, tests, vulnerability scan, Connect lint and the evaluation gate. |
