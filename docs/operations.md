# Running and operating the stack

The detail behind the README's [Run it](../README.md#run-it), [Reading the board](../README.md#reading-the-board) and [Operating it](../README.md#operating-it): the model servers, the detail page, dead letters, how outages are handled, a Prometheus override, the failure drills, the hosted mode, migrations, services and topics.

## Model servers

- **Which model server:** the bundled Ollama (`LLM_BASE_URL=http://ollama:11434/v1`) with `LLM_MODEL=gemma4:e4b-it-q4_K_M-text`: the published tag's weights without the image/audio projector and draft model, which do not fit the bundled server's 7 GB limit. `model-pull` builds it on the first start. It runs on CPU inside the Docker VM (see Speed below). Leave `LLM_MAX_CONCURRENCY` at its default of 1: Ollama serves one call at a time, and the two workers already fill it.
- **The host's Ollama, opt-in (the GPU on a Mac, where Docker cannot use it):** `ollama pull gemma4:e4b-it-q4_K_M`, run Ollama with at least the bundled server's context, `OLLAMA_CONTEXT_LENGTH=8192 ollama serve` or the context slider in the Ollama app ([Ollama context length](https://docs.ollama.com/context-length)), and set four lines in `.env`: `LLM_BASE_URL=http://host.docker.internal:11434/v1`, `LLM_MODEL=gemma4:e4b-it-q4_K_M`, `LLM_FALLBACK_URL=http://ollama:11434/v1` and `LLM_FALLBACK_MODEL=gemma4:e4b-it-q4_K_M-text`. Each worker then asks the host whether it lists `LLM_MODEL`. If it does not answer within 5 s or lacks the model, the worker uses the bundled Ollama with the fallback model, which `model-pull` stocks on the first start even when the host serves the model. Each worker logs its choice and the reason (`model endpoint chosen`). It chooses once, at start: if that server goes away later, records wait until it is back (the circuit breaker), and `docker-compose restart worker-priority worker-standard` chooses again.
  - **Context:** the worker sizes its prompts for the bundled server's 8k (`FETCH_MAX_CHARS`). Ollama's default below 24 GiB of VRAM is 4k, which refused the longer prompts with status 400 and dead-lettered those records (3 of 5 in the run under Speed; such a record is now retried without its advisory pages, then stored as `extraction_failed` if still too long, see [Dead letters](#dead-letters)). So at start each worker loads its model through Ollama's own API and reads the context the server runs it with (`/api/ps`). Below `LLM_MIN_CONTEXT` (default: the bundled server's `OLLAMA_CONTEXT_LENGTH`), the worker refuses to start and names the setting to raise; no record is read. It also refuses a `FETCH_MAX_REFS` x `FETCH_MAX_CHARS` whose pages, with `LLM_MAX_TOKENS` and the rest of the prompt, would not fit `LLM_MIN_CONTEXT` (the derivation in `docker-compose.yml`). Set `LLM_MIN_CONTEXT=0` for an endpoint that is not Ollama.
  - **colima:** nothing to set. Ollama listens on 127.0.0.1:11434 by default ([Ollama FAQ](https://docs.ollama.com/faq)), and colima forwards `host.docker.internal:11434` from the VM to it: measured from the VM with the Mac's Ollama on 127.0.0.1, listing the models took 75 to 140 ms.
  - **Docker Desktop:** `host.docker.internal` resolves to the host ([Docker Desktop networking](https://docs.docker.com/desktop/features/networking/networking-how-tos/)). Whether it reaches an Ollama listening only on 127.0.0.1 was not tested here; if the workers log the fallback with a connection error, start Ollama with `OLLAMA_HOST=0.0.0.0` (Ollama FAQ), which also opens it to your network.
  - **Linux (Docker Engine):** `host.docker.internal` is not defined unless you add it: `extra_hosts: ["host.docker.internal:host-gateway"]` on both workers in a compose override (`host-gateway` is the host's internal IP; [docker run --add-host](https://docs.docker.com/reference/cli/docker/container/run/)). Ollama must also listen on that address, not only 127.0.0.1. Without both, the workers use the bundled Ollama.
- **Speed with the host's Ollama:** measured 13 December 2026 on an Apple-silicon Mac (Ollama on the GPU, default 4k context), offline demo: both workers chose the host; the two CVEs whose prompts fit took 34 s (3 model calls) and 40 s (6 calls) of model time, and all five were settled 85 s after `up`. The other three were refused at 4k and dead-lettered, which is why the 8k setting above is needed; a worker now refuses to start on that host instead (Context, above). At 8k, measured 14 December 2026 (the Ollama app on the GPU, context 8192, the model already on disk, offline demo): both workers chose the host; the first row was on the board 104 s after `up` and the first P1 172 s after it; no dead letters. The bundled CPU path's first start, with its one-time 6.6 GB download, is not timed.
- **Speed with the bundled Ollama:** CPU only, inside the Docker VM. Measured 13 December 2026 (colima, 6 CPUs, the host endpoint made unreachable on purpose): both workers chose the bundled Ollama with the -text build; all five demo CVEs were published and none dead-lettered, 23.6 minutes from worker start to the last result (283 s per CVE, both workers sharing the one server; one model call took 17 s to 3 min). An earlier run that day, of the same build and limit, published the five at 141 s per CVE. In both runs the memory limit killed `llama-server` mid-answer twice; the workers' retries covered every kill. [Capacity and limits](../README.md#capacity-and-limits) works from these two figures.

## Health

**Container health:** a worker is `healthy` while its process is alive (`/healthz`), including while it is holding records through a model or database outage (each hold round logs a warning with the CVE and round, and counts in `triage_record_holds_total` on the ops port); the API is `healthy` only when it can serve (`/readyz`: database and its own listener). Dependency state for a worker is on `/readyz` on its ops port.

## The detail page

Click a card on the board for its detail page, at `/cve/<id>`. It has, in order:

- The priority and status tags, the `exploited` tag when the CVE is on CISA's known-exploited (KEV) list, then, when the result stores them, a signals line: KEV when listed, the CVSS score and its version (or "not stated") and the EPSS score (or why there is none).
- The rationale; for a `rules` decision, the rule bounds in words under it (as in [How the priority is set](../README.md#reading-the-board)); then **Needs review** and **Failed checks** in plain sentences when the result is in review, and **Checks on the answer**: each guard and its outcome.
- **Decided by:** `model` when the model's priority was used as it was; `classifier` when the classifier stood in for the model, clamped to the bounds; `rules` when the model failed or went outside the bounds. The model and prompt versions follow.
- **What the advisory says:** product, affected versions, fixed versions and preconditions.
- **Evidence:** each quote, with the field it backs and the source it came from, then the advisory links.
- **Does it affect us?** In inventory yes or no; affected and precondition met as `yes`, `no` or `unknown` (`unknown` when nothing settles it). Each matched asset shows its version, source file, `confirmed_by` (a scanner), reachability and how it was linked (`linked_by`). A name the model was asked about shows as **Same software**, **Not the same software** or **Possible match** (unsure: goes to review). A reachability `no` means no call path was found. It never lowers the priority, and it sends the result to review unless the CVE is exploited.
- **Blast radius**, when a dependency graph is loaded: every repository, service and image that holds the package.
- **Fix:** the action, then what to do:
  - `bump`: raise the package version in the manifest to the fixed one. The only action that can get a proposed diff (see [Proposed fixes](inventory.md#proposed-fixes-optional-off-by-default)).
  - `upgrade`: upgrade to the fixed version by hand (a server or appliance, a distribution package, or a version that cannot be compared with ours). No diff is proposed.
  - `upgrade_needs_code_changes`: a fixed version exists, but moving to it is a breaking change. Plan the code changes first. No diff is proposed.
  - `mitigate`: no fixed version we can move to is known. Apply the advisory's workaround until one ships.

  The breaking-change verdict and who decided it follow, then the pull request link or "Pull request not opened" with the reason.
- **Proposed change:** the diff, when there is one. It is a proposal only: the manifest line changes, the lockfile does not.
- **History:** every earlier result for the CVE.

## Dead letters

Read the causes with `docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'`. By the `dlq-error` header:

- `decode record: …`: the lane record is not a valid NVD record. A replay sends it straight back; find who wrote it from `dlq-topic`, `dlq-partition` and `dlq-offset`, and do not replay it.
- `model call: status 5xx …` ending `so this record makes the model server fail`, or `model call: status 4xx …`: the model refuses this record. A 4xx whose body says the prompt is longer than the context length is not dead-lettered: the record is triaged again without the advisory pages (its rationale then says they were left out), and if that is still too long it is stored as `extraction_failed` with the rule-based priority, its rationale saying the prompt was over the context. To get a model answer for it, raise `OLLAMA_CONTEXT_LENGTH` or lower `FETCH_MAX_CHARS` (`.env.example`), then `make retriage-all`. For any other 4xx or 5xx, fix the cause, then replay.
- `… canary failed too, so the server is down` or `model unavailable: circuit breaker open`: the record was held through every outage round. Replay once the model is steady.
- `result does not match the triage schema`, or a Postgres error ending `(SQLSTATE 22…)` or `(SQLSTATE 23…)`: the results sink refused a result its table cannot hold. That is a bug: report it with the record, and replay after the fix.
- `webhook rejected the alert with HTTP …`: fix the webhook first (see `make replay-dlq` below).
- `produce for <topic>[<partition>]@<offset> to <topic>: …` naming a record too large or invalid: the broker refused the worker's output for this record itself, so a replay fails the same way. Any other produce error stops the worker instead, with nothing committed, since every record would hit it.

`make replay-dlq`: once the cause is fixed, copies every record dead-lettered before the run started from `triage.dlq` back to the topic it came from. A record that fails again during the run stops it and is copied once more (with any fetched alongside it); fix that cause and run it again. For an alert the webhook rejected (`dlq-error` says `webhook rejected the alert with HTTP …`), fix the webhook first: while it still rejects the alert, each replay posts it once more and sends it straight back to `triage.dlq`.

## Outages and re-triage

**A KEV add after triage.** When a CVE is added to KEV after it was triaged, `retriage` sends its stored record back for a new triage, with no NVD call. If that result never lands, it is sent again after 1, 2, 4 and 8 hours (5 sends over 15 hours), then stops. So a stuck rerun costs at most 5 model runs. `make drill-status` keeps listing it under "KEV reruns not landed" until a person fixes the cause and runs `make retriage-all`. Only the results sink sets a row's KEV flag, from the stored result.

**During an EPSS outage.** Routing records the failure in `enrich_epss_failures` and does not read the missing score as 0:

- A record that could be ours (a vendor we list, or no product data) goes to `cve.standard`, flagged `signals.epss_unavailable`. The worker treats its EPSS as unknown, and the result goes to review.
- Any other record goes to `cve.ignored` with `ignored_reason: epss_unavailable`, for `make reroute` once EPSS is back. Sending them all to a lane would put the whole feed on one model slot for the outage.
- A record whose only change is that EPSS was unavailable is skipped, so the stored result decided with EPSS stays. The skip is counted in `triage_records_total{outcome="skipped"}`. A record that changed in any other way is still triaged, with EPSS treated as unknown.

**At start.** Before it reads a record, each worker sends one small completion to the model and to the verifier (`VERIFY_MODEL`). A 4xx there (other than 401, 403, 404 and 429, which are logged and waited out like a down server) is a config fault, such as an unsupported field. The worker then exits and names the switches to change (see [Hosted model, one call](#hosted-model-one-call)), instead of dead-lettering every record. `VERIFY_BASE_URL` falls back to `LLM_BASE_URL`, and the verifier uses `LLM_API_KEY` unless `VERIFY_API_KEY` is set; on the same URL the two share one client, and a verifier at another URL is sent `VERIFY_API_KEY` only. `VERIFY_BASE_URL` and `VERIFY_API_KEY` need `VERIFY_MODEL`: without it the second extraction runs on the main model, so the worker refuses to start rather than ignore them.

**How a worker waits out an outage.** A failed model call holds the record, and the whole record runs again, up to five rounds (`maxOutageRounds` in `internal/kafka/consumer.go`; a shortcut, not derived from a measured outage). One exception: the second extraction (multi mode, when a softer check fails) is the last call and only checks a result that already exists, so only it is tried again, `VERIFY_RETRY_MAX` times (default `RETRY_ATTEMPTS`, 3), with a first wait of up to `VERIFY_RETRY_BACKOFF` (default `BREAKER_COOLDOWN`, 15 s) doubling to `RETRY_MAX`. The first result is kept; if every try fails it goes to review with the reason `verify_error`. When the verifier is the main model and its breaker is open, the call is refused without reaching the model, so the record is held like any other refused call. Each hold round and each failed try logs a warning with the CVE. On the ops port, `triage_record_holds_total` counts hold rounds, and `triage_verify_failures_total{reason}` counts failed tries (`timeout`, `rate_limit`, `5xx`, `other`) and give-ups (`exhausted`). Why, and the worst-case wait: `docs/tradeoffs.md`, "A failed second extraction".

**A model 500.** It alone does not say whether the server is down or the record crashed it (Ollama answers 500 for both). After a 5xx the worker sends a canary, a one-word prompt that skips the breaker (`internal/llm`, `Client.Hold`). No answer: the server is down and the record is held. An answer: the record gets one more try, and a second 5xx dead-letters it as the cause. `triage_model_canaries_total{answered}` counts canaries: `false` is an outage being waited out, `true` is a suspect record; `true` growing with the dead-letter count means records that crash the model. The rule assumes the server runs one request at a time (`OLLAMA_NUM_PARALLEL` unset, which Ollama 0.40.21 treats as 1). With more, a record that crashes the runner also fails the calls running beside it, and those innocent records are dead-lettered after their second try. `make replay-dlq` sends them back.

**Re-triage is manual.** `make reroute` and `make retriage-all` never run on a schedule or at start. Without them, a CVE is re-triaged only when it arrives again, and then once, at full model cost: after a prompt-version bump every stored CVE is triaged again on its next arrival. On the bundled CPU model that is minutes per CVE, so on a demo database expect the first arrivals after an upgrade to be slow, or run `make retriage-all` when the stack is otherwise idle. Both send stored CVEs to `cve.standard`, so live priority work is never queued behind them. A stored CVE no longer in `cve.raw`, or a row from before results kept their input, is not sent.

**Old records are skipped.** A worker group that stays empty for `group_offset_retention_sec` (7 days by default) loses its offsets and re-reads its lane from the start. That replay is cheap. Before the pipeline runs, a worker skips every record older than the stored result for its CVE: it logs the skip at Debug and counts it in `triage_records_stale_total` (and as `skipped` in `triage_records_total`). A record equal to the stored one makes no model call unless its inputs or the prompts changed. CVSS and EPSS count only as their score band (`cve.ScoreBand`), so a score that drifts inside its band costs no model call. The results sink keeps its own version guard for races.

**The webhook URL is in the connect logs.** When a post to `ALERT_WEBHOOK_URL` fails, Connect 4.122.0's `http` processor logs the URL with its path; it redacts only the userinfo and the query. Here the logs stay on the same host as `.env`, which already holds the URL. Anyone who ships the container logs off the host must redact that path first, since a Slack-style webhook keeps its secret there.

## Prometheus, as an override

No Prometheus ships; this recipe runs one beside the stack with the shipped rules. On 14 December 2026 a live Prometheus (this recipe, v3.17.0, 19 rules loaded, 3 targets scraped) evaluated the rules beside the stack: `TriageModelDown` went to firing 62 s after the host's Ollama was stopped by `make drill-model-down`; the breaker had opened 2 s after the stop. `make e2e` checks that its drills move the metrics the rules read: `triage_breaker_open` reads 1 while the model is down, and the dead-letter counters rise in the poison drill. CI evaluates two rules, with promtool's unit tests on made-up series (`ops/alerts_test.yml`): `TriageLaneBacklog` (an empty lane at 0 does not fire, a record older than 86,400 s does) and `ConnectDown` (fires with no `up` series for Connect, not with `up` at 1). The other rules were evaluated by hand once against scraped values, not by Prometheus. Put two files beside `docker-compose.yml`:

```yaml
# ops/prometheus.yml
rule_files: [/etc/prometheus/alerts.yml]
scrape_configs:
  - job_name: triage
    static_configs:
      - targets: ["worker-priority:9100", "worker-standard:9100", "connect:4195"]
```

```yaml
# docker-compose.override.yml (merge with yours)
services:
  prometheus:
    image: prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c   # the image CI checks the rules with
    volumes:
      - ./ops/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./ops/alerts.yml:/etc/prometheus/alerts.yml:ro
    ports: ["127.0.0.1:9090:9090"]
```

`docker-compose up -d prometheus`, then http://127.0.0.1:9090/alerts lists every rule and its state. `make drill-model-down` turns `TriageModelDown` to firing once the breaker opens, within two minutes at Prometheus's default 1m scrape and evaluation intervals. Keep the model down for more than a minute (the live run above kept it down 150 s): the breaker closes within 15 s of the model's return (`BREAKER_COOLDOWN`), so a 1-minute scrape can miss a shorter outage. Sending alerts on needs an Alertmanager, not included.

## Failure drills

`scripts/drills.sh` breaks one thing at a time on the running stack and prints what it expects next to what it saw. Each drill is `make drill-<name>`. The "observed" column is one run on 10 December 2026: the compose stack on colima, both workers pointed at Ollama on the host (`qwen3.5:4b`, the default model then) through a TCP proxy so the model could be taken away. On the bundled CPU model the same drills pass or fail the same way but wait much longer.

| Drill | Command | Expected | Observed |
|---|---|---|---|
| Happy path, full recorded sample (run before offline mode defaulted to the demo set and stopped fetching recent known-exploited CVEs) | `NVD_SAMPLE_PATH=/seed/nvd_sample.json make up-offline`, then `make drill-status` | Every CVE a lane hands to a worker ends as a row; board and API answer | 70 records in `cve.raw` (60 sample, 10 re-queued from the KEV list), 32 priority, 3 standard, 35 ignored. All 35 lane CVEs stored, eight of them after `make replay-dlq` (the two defects below had dead-lettered them); board 200, API 200 |
| Live NVD poll | `make up` | One poll writes what NVD lists for the window, then moves the cursor | Cursor `00:04:53Z` to `02:34:06Z`; `cve.raw` +91; NVD's own count for that window: 91; missing: 0 |
| Connect killed between the write and the cursor save | `make drill-connect-kill` (kills at once); the run here stopped Postgres during the page fetch so the save could not happen, then `kill -9` | Cursor unchanged after the crash; the window is polled again; no CVE missing; duplicates are fine | 2,601 records written (six pages of 500), cursor still `05:36:20Z` after the crash; restart wrote the 2,601 again and moved the cursor; 2,601 ids listed by NVD, 0 missing |
| Worker killed mid-record | `make drill-worker-kill` | The unfinished records are processed again; no dead letters; one row per CVE | Killed with 3 records unfinished; after restart results 49 to 52, rows 44 to 47, dead letters unchanged |
| Model unreachable | `make drill-model-down` | Breaker opens; records wait in the lane; dead-letter count does not move; work resumes by itself | Breaker open within 1 s; for 90 s results stayed at 14 and dead letters at 8; breaker closed 1 s after the model came back and results grew again. With a record in flight (14 December 2026, the bundled CPU Ollama at context 8192, Ollama stopped while CVE-2026-990125 was read and not committed): the record was held, not dead-lettered, and its offset stayed uncommitted for the 60 s outage; it was triaged 107 s after the restart, model load on CPU included; dlq 0, no duplicate |
| Model endpoint answers 401/403 | start a worker with a refused `LLM_BASE_URL` | Same as an outage: held, not dead-lettered | Before the fix: 6 records dead-lettered in seconds. After: 45 s of 403 answers, breaker open, dead letters unchanged |
| Postgres stopped for 30 s | `make drill-postgres-down` | API not ready, then ready; workers hold records; sink catches up; nothing lost | API `not-ready`, board 500; a record that arrived during the outage waited (lag 1) and was stored 12 s after the database returned; dead letters unchanged. Before the fix the same record was dead-lettered after three quick retries |
| Redpanda restarted | `make drill-redpanda-restart` | Connect and workers reconnect with no manual step | A record written after the restart became a row; dead letters unchanged |
| Poison records | `make drill-poison` | Malformed input and malformed result both land in `triage.dlq` with the reason; the good result after them is stored | Dead letters 8 to 10; `dlq-error=decode record: invalid character ...` with source topic, partition and offset; `dlq-error=... result does not match the triage schema`; the good row was stored |
| Exploited flaw in a product we run | `make drill-p1-alert` | P1; one alert at the webhook; the same record again makes no model call; a changed record is re-triaged with no second alert; an older version never overwrites, and the skip is logged | `P1 published`, upgrade 7.4.4 to 7.4.7, 1 alert. Repeat: model calls 120 to 120, skipped 0 to 1. Changed record: version 4 to 6, still 1 alert. A version 0 result reached `triage.results`; the row stayed at 6 (versions were `cve.raw` offsets then; they are now its append time in ms, and the worker now skips an older record before the model) |
| CVE added to the KEV list after triage | `make drill-kev` | Re-triaged from its stored record (no NVD call) with reason `kev_added`; shows `kev=true` once that result is stored | `CVE-2026-104881`: `P4 review version=0 kev=false` to `P1 review version=7 kev=true`, reason `kev_added`, 1 alert, in 52 s. Measured when the record was fetched from NVD again and versions were offsets; not re-run since |
| Internal address in a reference URL | `make drill-ssrf` | Refused at connect time and logged; the CVE is still triaged | `https://169.254.169.254/latest/meta-data/ -> destination not allowed`, same for `localhost` (`::1`); row `P3 published`, 0 pages read |
| Standard lane | part of the happy path | `worker-standard` consumes `cve.standard` | It triaged all its records, e.g. `CVE-2026-125160 P4 published`, 4 model calls, 71 s |
| Profiler | `PPROF_ENABLED=true`, then `make drill-pprof` | Profiles on the ops port inside the network only | Heap profile 10,418 bytes from `worker-priority:9100`; published API port answers 404 for `/debug/pprof/`; port 9100 unreachable from the host |

The model drill stops the bundled Ollama by default, the workers' default endpoint (with the host opt-in, only a worker that fell back uses it). To take away another endpoint, pass the two commands: `MODEL_STOP="docker stop my-proxy" MODEL_START="docker start my-proxy" make drill-model-down`.

The host's Ollama app on a Mac (14 December 2026, passed: breaker open 2 s after the stop, held record stored 65 s after the restart, dead letters 0): `MODEL_STOP='pkill -f /Applications/Ollama.app/Contents/MacOS/Ollama; pkill -f "Ollama.app/Contents/Resources/ollama serve"; while curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' MODEL_START='open -a Ollama; until curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' make drill-model-down`. `osascript -e 'quit app "Ollama"'` does not do it: with a model loaded the app answers "User canceled" and keeps serving. The app keeps its context setting across the restart.

## Hosted model, one call

Off by default. `TRIAGE_MODE=single` replaces the route, extract and decide calls with one call that returns the class, the facts with their quotes, a priority and a rationale. It is meant for a model large enough to hold the whole task, which in practice means a hosted one. Any OpenAI-compatible endpoint works; there is no second client.

```sh
TRIAGE_MODE=single LLM_BASE_URL=https://<endpoint>/v1 LLM_API_KEY=<key> LLM_MODEL=<model> \
  LLM_REASONING_EFFORT=omit LLM_MAX_CONCURRENCY=4 LLM_MIN_CONTEXT=0 make up-offline
```

- **No model is named here on purpose.** `LLM_MODEL` has no hosted default.
- **Request differences are switches, not code:** `LLM_MIN_CONTEXT=0` turns off the start-up context check, which asks Ollama's own API and so fails on any other server; `LLM_MAX_TOKENS_FIELD=max_completion_tokens` and `LLM_OMIT_TEMPERATURE=true` for models that refuse `max_tokens` or a temperature; `LLM_REASONING_EFFORT=omit` sends no `reasoning_effort`. The key is sent as a bearer token and is replaced by `[redacted]` in the start-up log. A worker whose first call is refused with one of these faults exits at start and names them (see "At start" under [Outages and re-triage](#outages-and-re-triage)).
- **What the code checks after the call, in order** (each is recorded on the result as `guards`):
  1. `input`: every source is cut to a fixed length and wrapped in markers it cannot close.
  2. `schema`: one JSON object, a known class, a known priority, a rationale.
  3. `evidence`: every version and quote must be in the source it names, and each fixed version and range bound must be in an accepted quote of either version field (the same check multi mode uses). A range whose own quote states its version as another bound than the model gave ("X and below" read as from X or before X, "up to X (exclusive)" read as from X) is put to one narrow model question (`bounds-v1`): from, through, before or unclear, with words copied from that quote that hold the version. A guarded answer moves the bound; anything else drops the range and sends the result to review. A lone lower bound X that the same answer lists as a fixed version is kept as < X. A quote that holds only versions and the product name is refused, since it does not say what the versions are, and the answer goes to repair.
  4. `inventory_match`: the publisher's products and the model's product against what we run. The model can add a match, never remove the publisher's. A vendor or product name in the inventory file's `aliases` table counts as the same vendor or product ("Grafana OSS" for Grafana), in the router's lookup keys as in the worker (`TestAliasKeysAgree`); any other vendor mismatch (Spring Framework filed under "Spring", Debian's redis) matches by product name only and goes to review. The publisher's version ranges for each matched asset are shown to the model next to the version we run, as untrusted data. Multi mode's decide prompt leaves them out: there they raised priorities (`docs/tradeoffs.md`).
  5. `hard_bounds`: exploited and ours is P1; not ours is P4; otherwise a P1 needs a call path from our code (`yes` under Reachability), so advisory text alone tops out at P2; whatever the model said. A CVE whose affected packages are pinned only in template code (a manifest under a directory named `template`, `templates`, `example`, `examples`, `scaffold`, `scaffolds`, `sample` or `samples`, any case) is at most P2, and exactly P2 when exploited: the product does not run it, but users who copy it do. So is one held only as a dev dependency (npm `"dev": true`, Composer `packages-dev`, Pipfile `develop`, a Poetry group other than `main`): not in the runtime, but it runs in CI and the frontend build. One pinned only under a test folder (`tests`, `test`, `fixtures`, `__tests__` or `spec`, any case) is at most P3, and exactly P3 when exploited: it runs only in the test suite. Test fixtures (`testdata`) are not in the inventory at all. A precondition the inventory notes say is off (`notes: {"ldap_enabled": "no"}`) caps it at P3 only when a narrow model question (`precondition-v1`) confirms, with words copied from the precondition's own quote, that the advisory states it. A CVE takes the most urgent class among its affected packages, and the rationale names the class and the manifests. Multi mode clamps its decide step to the same bounds.
  6. `recompute_compare`: the priority is worked out again by rules from the checked facts. A model priority more than one level away goes to review at the rule priority.
  7. `confidence`: named checks on the answer (quotes found, publisher's product, router class, advisory page read; see `internal/triage/confidence.go`). Any page counts, the vendor's or not: each source records why it is the vendor's own in `vendor_evidence`, and no check reads it yet. All pass: publish. Any fails: review, with the failed checks on the result as `failed_checks`. There is no second-opinion call in this mode.
- **On a failed check:** the answer is sent back once with the reasons. If the second answer still has rejected fields but its product is backed by the sources, it is kept with those fields cleared (the `evidence` guard records `cleaned`), and the lost fields fail a check, so the result goes to review. If the second answer is not valid JSON or its product is rejected, nothing the model wrote is stored: the status is `extraction_failed` and the rules set the priority.
- **Switching mode re-triages:** each mode has its own prompt version, so a result stored by one is not skipped as unchanged by the other.

To score a hosted endpoint and price it, see [Evaluation](../README.md#evaluation).

## Schema migrations

The schema is versioned with [goose](https://github.com/pressly/goose) (used as a Go library, so the version is pinned in `go.mod` and no extra image is pulled). The files are in `db/migrations`, are compiled into the image, and are applied by the one-shot `migrate` service on every start. Starting with nothing pending is a no-op.

- **To change the schema:** add the next numbered file, for example `db/migrations/0002_add_index.sql`, with a `-- +goose Up` and a `-- +goose Down` part. Never edit a file that has been applied. Then `make up` (or `docker-compose build migrate && make migrate` on a running stack). `make migrate-status` shows what is applied.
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
| `inventory` | Builds the inventory from `seed/sample-repo` and the declared infrastructure, then exits | `seed/` | the `generated` volume |
| `graph-load` | Loads the lookup keys Connect routes by, and the dependency graph when `GRAPH_PATH` is set (one transaction per source, other sources kept), as `connect_rw`, then exits. Connect and the workers wait for it | the inventory and scan reports | Postgres `inventory_keys`, `nodes`, `edges`, `load_version` |
| `ollama`, `model-pull` | Local model server; downloads the model once, then exits | | |
| `connect` | Seven pipelines in streams mode: NVD and KEV ingest, enrich and route, re-triage, the KEV rerun count, results sink, alerts sink | NVD, KEV, EPSS, topics | topics, Postgres, webhook |
| `worker-priority`, `worker-standard` | The model workflow, one process per lane | `cve.priority` / `cve.standard` | `triage.results`, `triage.alerts`, `triage.dlq` |
| `api` | Board and JSON API, read-only | Postgres | |
| `webhook` | Stand-in alert receiver | | its log |

## Topics

| Topic | Partitions | Kept | Holds |
|---|---|---|---|
| `cve.raw` | 12 | compacted | Latest NVD record per CVE. Stamped by the broker (LogAppendTime); that time is the version the results sink guards on |
| `cve.priority`, `cve.standard` | 3 | forever (no time or size limit) | Work for the model. Three, because the model is the limit, not the broker. Never expired: a backlog that outgrew a fixed window would lose untriaged CVEs with no error |
| `cve.ignored` | 12 | 30 days | Records the rules skipped, for audit, each with `ignored_reason`: `rejected`, `no_description`, `old`, `vendor_only_no_signal`, `no_product_data_no_signal`, `not_in_inventory`, or `epss_unavailable` when the EPSS lookup failed (see [Operating it](../README.md#operating-it)). A record enrichment could not process carries the error in its `enrich-error` header and, when it is JSON, `ignored_reason: processing_error` (counted in `enrich_record_errors` on Connect's `/metrics`) |
| `kev.events` | 12 | compacted | CISA known-exploited entries |
| `triage.results` | 12 | compacted | Latest result per CVE |
| `triage.alerts` | 12 | 14 days | A record each time a CVE becomes P1 |
| `triage.dlq` | 12 | 14 days | Records that failed, with the reason in headers. Results the sink refuses are also counted as `triage_results_dead_lettered` on Connect's `/metrics` |
| `fix.proposals` | 3 | 14 days | Proposed version bumps; written only when `FIX_MANIFEST_DIR` is set |

## Running the evaluation

Run `make inventory` first: the labels name assets the scan produces.

```sh
go run ./cmd/eval score -mode multi -model <model>                     # the whole triage on the labelled rows
go run ./cmd/eval score -mode single -model <model> -base-url https://<endpoint>/v1 -price-in <in> -price-out <out>
go run ./cmd/eval pairs -model <model>                                 # the "same package?" decider, eval/name_pairs.json
go run ./cmd/eval breaking [-model <model>]                            # the breaking-change verdict, eval/breaking_rows.json
```

Cost per CVE = (tokens in x price in + tokens out x price out) / 1,000,000, from the tokens the endpoint reports; prices are yours to supply, per million tokens. Not run against a hosted endpoint here: no key was available.
