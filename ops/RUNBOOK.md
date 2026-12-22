| `answer does not match the answer_cache schema`, or a Postgres error ending in a class 22 or 23 SQLSTATE in brackets | Connect (`connect/streams/sink_answers.yaml`) | A bug: report it with the record. Losing the answer only costs a model call; replay after the fix |
# Runbook

The alert table is in [README, Operating it](../README.md#operating-it). This file holds the longer recipes.

## Dead letters by cause

Read them, with their headers:

```sh
docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'
```

| `dlq-error` header | Written by | What to do |
|---|---|---|
| `decode record: …` | worker (`internal/cve/record.go`) | Not a valid NVD record; a replay sends it straight back. Find its writer from `dlq-topic`, `dlq-partition` and `dlq-offset`; do not replay it |
| `model call: status 4xx …`, or `model call: status 5xx … (canary answered after N tries, so this record makes the model server fail)` | worker (`internal/llm/client.go`) | The model refuses this record. Fix the cause, then `make replay-dlq`. A prompt over the context is never dead-lettered: raise `OLLAMA_CONTEXT_LENGTH` or lower `FETCH_MAX_CHARS`, then `make retriage-all` |
| `… (canary failed too, so the server is down: …)` or `model unavailable: circuit breaker open` | worker (`internal/llm`) | Held through every outage round first. `make replay-dlq` once the model is steady |
| `result does not match the triage schema`, or a Postgres error ending in a class 22 or 23 SQLSTATE in brackets, such as `(22007)` or `(23505)` | Connect (`connect/streams/sink_results.yaml`) | A bug: report it with the record, replay after the fix |
| `webhook rejected the alert with HTTP …` (400, 413, 415 or 422) | Connect (`connect/streams/sink_alerts.yaml`) | Fix the webhook first: while it still rejects, each replay posts the alert again and dead-letters it again. Then `make replay-dlq` |
| `produce for <topic>[<partition>]@<offset> to <topic>: …` (record too large or invalid) | worker (`internal/kafka/consumer.go`) | The broker refuses this record's output, so a replay fails the same way |

`make replay-dlq` copies every record dead-lettered before the run started back to the topic in its `dlq-topic` header. A record that fails again stops the run; fix that cause and run it again. A record with no `dlq-topic` header is skipped with a log line.

## Schema changes

| Step | Command |
|---|---|
| Add a migration | New file `db/migrations/000N_<name>.sql`, the next number, with a `-- +goose Up` and a `-- +goose Down` section |
| Apply pending migrations | `make migrate` (also runs on every start) |
| List applied versions | `make migrate-status` |
| Roll back one step | `docker-compose run --rm migrate down` |

Rolling back `0001_init.sql` drops `triage_history`, `triage`, `kev` and `connect_cursor`: every stored result. Take a backup first.

## Your own Prometheus

| Setting | Value |
|---|---|
| Job name | `triage`. `ConnectDown` in `ops/alerts.yml` selects `up{job="triage", instance="connect:4195"}` |
| Targets | `worker-priority:9100`, `worker-standard:9100`, `connect:4195` (inside the compose network) |
| Rules | `rule_files: [ops/alerts.yml]` |
| Alertmanager | None ships. Add your own to send alerts anywhere |

The bundled one: `docker-compose -f docker-compose.yml -f ops/prometheus.compose.yml up -d prometheus`, then http://127.0.0.1:9090/alerts. Its config is `ops/prometheus.yml`.

## API reference

| Endpoint | Returns |
|---|---|
| `GET /api/cves` | `{"cves": [...]}`, newest first |
| `GET /api/cves/<CVE id>` | The full result and its history; 400 for an invalid id, 404 when not stored |

| `/api/cves` parameter | Values |
|---|---|
| `priority` | `P1`, `P2`, `P3`, `P4` |
| `status` | `published`, `review`, `extraction_failed`, `low_value` |
| `since` | RFC 3339 timestamp |
| `limit` | Positive integer; default and maximum 200 |
| `before` | `<updated_at>,<cve_id>` of the last row, for the next page |

A bad value returns 400 with `{"error": "..."}` naming the parameter. The board shows at most 50 cards per column and then marks the count `50+`; use the API past that.

## Model-down drill on the Mac Ollama app

`osascript -e 'quit app "Ollama"'` does not stop it: with a model loaded the app keeps serving. Pass both commands:

```sh
MODEL_STOP='pkill -f /Applications/Ollama.app/Contents/MacOS/Ollama; pkill -f "Ollama.app/Contents/Resources/ollama serve"; while curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' \
MODEL_START='open -a Ollama; until curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' \
make drill-model-down
```
