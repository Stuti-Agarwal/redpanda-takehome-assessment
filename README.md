# README.md

- Run instructions (`docker compose up`), architecture diagram, topic table and the failure-tracing table.
- Demo script and the DLQ replay command; env vars with defaults.
- Write-up sections (two tradeoffs, surprises, why this matters) are left as headed placeholders for the author to write by hand.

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
