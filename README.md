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
- **Offline mode** replays 60 recorded CVEs (`seed/nvd_sample.json`), so the run does not depend on NVD. `make up` polls the live NVD API instead, starting two hours back.
- **Speed:** the bundled model runs on CPU inside the Docker VM. That is slow: measured on a 6-CPU VM, a model call took 40 to 165 s and a CVE took 4 to 9 minutes; five CVEs finished in the first ten minutes, and the 60-record sample needs over an hour. The board fills one CVE at a time.
- **Faster:** on a Mac, Docker cannot use the GPU. Run Ollama on the host (`OLLAMA_HOST=0.0.0.0 ollama serve`, `ollama pull qwen3.5:4b`) and start with `LLM_BASE_URL=http://host.docker.internal:11434/v1 LLM_MAX_CONCURRENCY=2 make up-offline`. The bundled Ollama still starts; it is simply not used. Measured the same way with the host's Ollama: five CVEs in about two and a half minutes.
- **No `.env` is needed.** Every setting and its default is listed in `.env.example`.

Useful commands:

| Command | What it does |
|---|---|
| `make ps` | Every service and its health |
| `make logs` | Follow all logs |
| `docker-compose logs webhook` | The P1 alerts that were sent (the default webhook is a stand-in that prints them) |
| `curl -s http://127.0.0.1:8080/api/cves` | Results as JSON |
| `make test` / `make lint` | Go and Connect unit tests; gofmt, vet and Connect lint |
| `make down` / `make clean` | Stop; stop and delete the data and the downloaded model |

## Services

| Service | Job | Reads | Writes |
|---|---|---|---|
| `redpanda` | Broker | | |
| `topic-init` | Creates the topics, then exits | | |
| `postgres` | Results, history, KEV list, NVD cursor. Three roles: `connect_rw`, `worker_ro`, `api_ro` | | |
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
| `cmd/` | One folder per binary (`worker`, `api`, `eval`). Each `main.go` only loads config and wires packages together. |
| `internal/` | All Go packages. Each has a `doc.go` stating its single job. Types in `cve`; pure logic in `triage` and `match`; one adapter per external system in `llm`, `fetch`, `kafka`, `store`; shared plumbing in `config`, `ops`, `retry`; glue in `worker` and `api`. |
| `internal/ops` | Health, readiness, metrics and (with `PPROF_ENABLED=true`) Go's profiler, all on the internal ops port only. Grab a CPU profile with `go tool pprof "http://127.0.0.1:<ops port>/debug/pprof/profile?seconds=20"`; `heap`, `goroutine`, `block` and `mutex` are under the same path. |
| `connect/` | Redpanda Connect configuration. `resources.yaml` holds shared caches and rate limits. |
| `connect/streams/` | One file per pipeline: two ingest pipelines, enrich-and-route, re-triage and two sinks. Run together in streams mode. |
| `connect/offline/` | Replacement ingest pipeline that replays the recorded NVD sample when NVD is unreachable. |
| `connect/tests/` | Unit tests for the Bloblang mappings. |
| `db/` | The Postgres schema, history trigger and least-privilege roles, loaded on first start. |
| `seed/` | Data shipped with the repo: the software inventory, the labelled evaluation set, a recorded NVD sample for offline runs and the demo fixtures. |
| `.github/workflows/` | CI: vet, tests, vulnerability scan, Connect lint and the evaluation gate. |
