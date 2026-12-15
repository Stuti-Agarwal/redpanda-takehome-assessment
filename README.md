# CVE exposure triage

New CVEs arrive faster than a team can read them, and most do not touch the software it runs. This stack reads new and changed CVEs from NVD, keeps the ones that could touch your software, and has a small local model read each advisory and say what is affected. Fixed rules bound the priority the model may give, so a wrong answer cannot hide an exploited flaw in a product you run. Results land in Postgres and on a board; each P1 is posted to a webhook.

```
NVD, CISA KEV ──> Redpanda Connect ──> cve.raw ──> Connect: enrich + route ──> cve.priority / cve.standard / cve.ignored
                                                                                   │
                                              Go worker: route, extract, check quotes, decide (local model)
                                                                                   │
                         board + JSON API <── Postgres <── Connect sink <── triage.results      triage.alerts ──> webhook
```

## Run it

Needs Docker, `docker-compose` (or `docker compose`) and `make`, with 11 GiB of memory for Docker's VM (`colima start --memory 11`, or Resources > Memory in Docker Desktop). Why 11: the memory caps of the services that keep running add up to 10,588 MiB (ollama 7g, redpanda 1500m, postgres and connect 512m each, the two workers and the API 256m each, the webhook stand-in 128m), and the VM keeps some for itself (colima set to 10 GiB reports 9.69 GiB to Docker): 10.34 + 0.31 = 10.65 GiB, rounded up to 11. `make up` and `make up-offline` refuse to start anything when Docker reports less than the 10,588 MiB of caps, and print the command to raise it.

Clone this repository and `cd` into it. No `.env` is needed for the bundled model.

**The 5-minute demo (with the host's model)**

First do the host's Ollama opt-in under What to expect, below (`.env` and `OLLAMA_CONTEXT_LENGTH=8192 ollama serve`); without it, step 1 runs the bundled CPU model.

1. `make up-offline`, then open http://127.0.0.1:8080/. It replays 11 recorded CVEs, one per routing path (`seed/README.md`).
2. The first P1 card, `CVE-2025-59718` (FortiOS, exploited, a version we run), appears on the board: 172 s after `up` with the host's Ollama (below). On the bundled CPU model, the default, it appeared 14 min 33 s after `up` (measured 14 December 2026, colima with 6 CPUs and 11 GiB, model already on disk; the first row of any priority came at 6 min 35 s), and its first start also downloads the 6.6 GB model once.
3. Click it. The detail page shows each evidence quote with its source, and the hard bound that made it P1: exploited and ours.
4. `make drill-model-down`. The model goes away; the breaker opens, the next records wait in their lane, the dead-letter count does not move, and work resumes by itself when the model is back. By default the drill stops only the bundled Ollama; on the host's model, pass the commands that stop and start it: `MODEL_STOP=… MODEL_START=… make drill-model-down` ([Failure drills](#failure-drills)).

Measured 14 December 2026 with the host's Ollama app on a Mac GPU (below), at an 8,192-token context, the model already on disk: the first row reached the board 104 s after `up` and the first P1 172 s after it, with no dead letters. The download of a true first start is not in those figures.

What to expect:

- **First start:** the one-time model download (about 6.6 GB) decides it. Measured with the earlier 3.3 GB model: every service healthy 4 min 36 s after a clean start, 4 min 30 s of which was the download at 12 MB/s; not yet measured with the 6.6 GB model: the download alone takes 6.6 GB divided by your link speed (about 9 minutes at 12 MB/s). If a first start looks stuck, `docker-compose logs -f model-pull` shows the download. Later starts take under a minute.
- **Disk:** the model (about 6.6 GB) in the `ollama` volume, plus the images and the topics. A lane record takes 2,233 B on disk, and an empty lane preallocates 6.3 MB (a 2 MiB first segment on each of its 3 partitions), measured 14 December 2026. Total: about 14.8 GB, measured 14 December 2026 with `docker system df -v` on a running stack: images 8.0 GB (the Ollama image alone 6.3 GB), the model 6.6 GB, the topics 170 MB (mostly preallocated segments) and Postgres 50 MB. `make clean` frees it.
- **The board stays empty at first:** a CVE appears only when its triage finishes. On the bundled CPU model the five demo CVEs the model reads took 141 to 283 s each; `make drill-status` shows the lane backlog meanwhile. Six of the eleven are ignored by rule and never appear on the board.
- **Which model server:** the bundled Ollama (`LLM_BASE_URL=http://ollama:11434/v1`) with `LLM_MODEL=gemma4:e4b-it-q4_K_M-text`, the published tag without the image/audio projector and draft model, which do not fit the bundled server's 7 GB limit. It runs on CPU inside the Docker VM. `model-pull` builds it on the first start. Leave `LLM_MAX_CONCURRENCY` at 1: Ollama serves one call at a time.
- **The host's Ollama, opt-in (the GPU on a Mac, where Docker cannot use it):** `ollama pull gemma4:e4b-it-q4_K_M`, run it with `OLLAMA_CONTEXT_LENGTH=8192 ollama serve`, and set `LLM_BASE_URL=http://host.docker.internal:11434/v1`, `LLM_MODEL=gemma4:e4b-it-q4_K_M`, `LLM_FALLBACK_URL=http://ollama:11434/v1` and `LLM_FALLBACK_MODEL=gemma4:e4b-it-q4_K_M-text` in a new `.env` beside `docker-compose.yml`. Those four lines are all it needs: every other setting has a default in `.env.example`. Each worker uses the host when it lists the model, else the bundled server, and logs its choice (`model endpoint chosen`). On Linux, also give both workers `extra_hosts: ["host.docker.internal:host-gateway"]` in `docker-compose.override.yml`, with Ollama listening on that address. colima, Docker Desktop, Linux and the measured speeds: [Model servers](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-model-servers) in the design notes.
- **Settings:** `.env.example` lists every setting compose passes, with its default, including the second-extraction model (`VERIFY_MODEL`, `VERIFY_BASE_URL`, `VERIFY_API_KEY`); `model-pull` also fetches `VERIFY_MODEL` when it runs in the bundled Ollama. `make up` polls the live NVD API, starting two hours back, with no API key, under NVD's keyless limit of 5 requests per 30 s (`connect/resources.yaml`).

| Command | What it does |
|---|---|
| `make ps` / `make logs` | Every service and its health; follow all logs |
| `docker-compose logs webhook` | The P1 alerts sent to the default stand-in receiver |
| `curl -s 'http://127.0.0.1:8080/api/cves?priority=P1&limit=20'` | Results as JSON, newest first. Filters: `priority` (P1 to P4), `status` (`published`, `review`, `extraction_failed`, `low_value`), `since` (RFC 3339; rows updated then or later), `limit` (default and cap 200). Next page: `before=<updated_at>,<cve_id>` of the last row you got. A bad value is a 400 that names the parameter. `/api/cves/<CVE id>` gives one result and its history |
| `make drill-status` | Records per topic, backlog per lane, rows by status, lane CVEs with no row, KEV reruns not landed |
| `make replay-dlq` / `make reroute` / `make retriage-all` | After a fix: replay dead letters; re-check stored CVEs against a changed inventory; re-triage after a prompt change ([Operating it](#operating-it)) |
| `make down` / `make clean` | Stop; stop and delete the data and the downloaded model |

## Reading the board

The board at http://127.0.0.1:8080/ has three columns: **P1** (every P1; one not yet published carries its status, such as `review`, as a tag), **P2: patch this cycle** (published P2) and **Needs review** (everything else waiting for a person). Each column shows at most 50 cards; a count ending in `+` means the API holds more. The page reloads every 5 seconds. A card shows the CVE, its priority, an `exploited` tag when the CVE is on CISA's known-exploited (KEV) list, the product, the assets it may affect (affected `yes` or `unknown`) and the fix version when known, the rationale and, for a review, why a person must look.

**How the priority is set.** Rules bound the model: exploited and ours is P1, even when the versions say we run a fixed one, and then a person checks it; not ours, or fixed and not exploited, is P4; otherwise a P1 needs a call path from our code ([Reachability](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-reachability) in the design notes), so advisory text alone tops out at P2; ours but not in the configuration the attack needs is at most P3; template, dev-only and test-only code is capped lower. Inside those bounds the model picks the level; when the model fails, severity and EPSS pick it.

**Checks, not a score.** A result is `published` when every named check passes, and goes to `review` when any fails or a rule asks a person to confirm; the card and the detail page give the reason. `extraction_failed` (the model's answer was unusable after one retry, so the rules set the priority), `low_value` (stopped early: not ours, not exploited) and published P3 and P4 are linked from the board's footer as JSON. What the detail page shows: [The detail page](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-the-detail-page) in the design notes.

## Use it on your own software

Out of the box the stack triages for a sample company: the assets declared in `seed/infrastructure.json` and the manifests in `seed/sample-repo/`. To make it yours, put two things under `seed/` (the one folder the containers mount) and point the one-shot `inventory` service at them. Leave `seed/infrastructure.json` as it is: `make test`, `make lint` and the eval labels read it.

1. **Your declared assets** (appliances, platforms and servers no lockfile lists), in a file of your own such as `seed/my-assets.json`, in the same format (`notes` and `aliases` are explained in `seed/README.md`):

   ```json
   { "assets": [ { "name": "edge-fw-01", "vendor": "Palo Alto Networks", "product": "PAN-OS", "version": "11.1.2",
                   "notes": { "internet_facing": "yes" } } ] }
   ```

   Each asset needs `name`, `product` and the exact version you run (`11.1.2`; a range or `11.x` cannot be compared, so whether it is affected stays unknown); a worker refuses to start on an asset without `name` or `product`. `vendor` narrows the match. Use the vendor and product as NVD records name them (`affected` in the record): names are compared as lowercase letters and digits, so `palo_alto_networks` and "Palo Alto Networks" agree; another spelling needs an `aliases` entry.

2. **Your code:** a checkout under `seed/`, such as `seed/my-repo/`. The `inventory` service scans one `-repo`; several repositories need `make repo-graph`, which reads `seed/repos.json` ([Several repositories](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-several-repositories-the-dependency-graph) in the design notes). It runs Go; without Go on the host, run it in the Go image: `docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/go -v "$PWD:/src" -w /src golang:1.27 make repo-graph` (it needs the network, and on colima or Docker Desktop a clone under your home directory).
3. **An override.** Compose reads `docker-compose.override.yml` beside `docker-compose.yml` by itself. Add `"-sbom", "/seed/<file>.cdx.json"` for an SBOM ([Where the inventory comes from](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-where-the-inventory-comes-from) in the design notes).

   ```yaml
   # docker-compose.override.yml
   services:
     inventory:
       command: ["inventory", "-repo", "/seed/my-repo", "-merge", "/seed/my-assets.json", "-out", "/gen/inventory.json"]
   ```

4. **Your alert receiver:** set `ALERT_WEBHOOK_URL` in `.env` to your chat or pager webhook. Each CVE that becomes P1, in review or not, is POSTed there as JSON: `{"text": "P1 (review) CVE-…: Fortinet FortiOS. <rationale>", "cve_id": "CVE-…", "idempotency_key": "<cve>/<triaged_at>"}`, the same key on a resend of one triage. A wrong or revoked URL (any error answer but 400, 413, 415 or 422, or none) holds the alerts in `triage.alerts`, retried until it is fixed; those four dead-letter the alert ([Operating it](#operating-it)). No auth header is sent: the secret goes in the URL, as Slack and Teams webhooks carry it. A failed post logs that URL, path included, in the connect logs: restrict who reads them ([details](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-outages-and-re-triage) in the design notes). PagerDuty's Events API wants its own body, so put a relay in front. Test it first: with the URL set, `make up-offline` posts CVE-2025-59718 as a P1 once its triage finishes. The default receiver is a stand-in that only prints the posts.
5. `make up` (not `make up-offline`: its recorded CVEs were chosen for the sample). No Go is needed on the host. `docker-compose config inventory` shows the command the stack will run. Measured 14 December 2026 (host model) on a running stack: with the override above and a re-run of `inventory` and `graph-load`, and no Connect or worker restart, a new version of CVE-2026-990120 (PAN-OS, which the default inventory ignores) was published 23 s after it was produced, against edge-fw-01 11.1.2, affected, fix 11.1.4. A `make up` live run on a customer repository, 14 December 2026 (host model, Redpanda Connect's own Go source, 1,759 scanned assets, no `make repo-check`): in 19 minutes NVD and the KEV list gave 53 records, 25 were routed to the lanes and 22 CVEs were triaged, all P4 with no asset affected; Windows CVEs reached the standard lane through the Microsoft keys of its Go modules and the model ruled them out. One record whose prompt exceeded the 8,192-token context was dead-lettered. Such a record is no longer dead-lettered: it is triaged again without the advisory pages, and if the prompt is still too long it is stored as `extraction_failed` with the rule-based priority and the reason in its rationale. `TestPromptOverContextIsExtractionFailed` (`internal/triage`) feeds the pipeline that 400 answer from a stub server, and `TestPromptOverContextRetriesWithoutPages` checks the retry; the live record was not re-run.

With Go on the host, [the repository check](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-the-repository-check) (design notes) also adds reachability and OSV: `make repo-check SAMPLE_REPO=seed/my-repo ASSETS=seed/my-assets.json SBOM= IMAGE=<an image in the local daemon>` (`SBOM=` names your SBOM, or none), then start with the line it prints, using `make up`. It sends each package name and version to api.osv.dev: put patterns for private names in `seed/osv_skip.json` first, or set `OSV_OFFLINE=1`. After you change the inventory on a running stack, run `make reroute` so CVEs already seen are checked against it.

## Operating it

One row per failure: what you see, the metric, the alert rule and what to do. Workers export metrics on their ops port (`worker-priority:9100/metrics`, `worker-standard:9100/metrics`), Connect on `connect:4195/metrics`; none is published outside the compose network. Read them from inside it, as the drills do: `docker-compose exec -T connect wget -qO- http://worker-priority:9100/metrics`. No Prometheus ships; the rules do ([one runs beside the stack](#prometheus-beside-the-stack)). Scrape these three targets from inside the compose network in one job named `triage` (`ConnectDown` selects Connect by that job and `connect:4195`) and load `ops/alerts.yml` (`rule_files: [ops/alerts.yml]`). Each rule's `runbook` annotation names its row below. Every alert fires on the first occurrence (`== 1`, `> 0`), except lane age, whose day is derived under [Capacity and limits](#capacity-and-limits); worker down, Connect down and P1 alerts held, which wait two scrapes (`for: 2m`); and lane stalled (`for: 3m`: the lag, read and scraped once a minute each, can show records for 2m after the lane drains, plus one scrape). In `increase(…[1h])` the range only sets how long an alert stays up after the last failure; any range that spans two scrapes sees every increase.

| Failure | Symptom | Metric | Alert | Runbook |
|---|---|---|---|---|
| Model down | The board stops filling; records wait in their lane | `triage_breaker_open` (worker) | `TriageModelDown`: `triage_breaker_open == 1` | Check the endpoint in `LLM_BASE_URL` (the bundled one: `docker-compose logs ollama`). Records resume by themselves when it answers. `make drill-model-down` rehearses it |
| Lane backlog | Results arrive later and later | `triage_lane_oldest_record_timestamp_seconds{lane}` (worker): when the oldest record the worker fetched and has not finished was written to its lane, 0 when none is waiting | `TriageLaneBacklog`: `time() - triage_lane_oldest_record_timestamp_seconds > 86400 and triage_lane_oldest_record_timestamp_seconds > 0` | `make drill-status` shows the backlog per lane. Raise `LLM_MAX_CONCURRENCY` only if the endpoint serves calls in parallel, or point `LLM_BASE_URL` at a faster endpoint ([Capacity and limits](#capacity-and-limits)). The standard lane also waits by design while the priority lane has records left: `triage_llm_yielding` on worker-standard is above 0 while it waits. A failed lag check lets the call through, logs a warning and counts in `triage_lag_check_errors_total` |
| Lane stalled | CVEs stop being triaged, and the lane age reads 0 | `triage_lane_lag_records{lane}` (worker, read from the broker every minute): records past the group's committed offset | `TriageLaneStalled`: `max(triage_lane_lag_records) by (lane) > 0 and max(triage_lane_oldest_record_timestamp_seconds) by (lane) == 0` for 3m | Check the worker log for fetch errors, "commit failed", and the group (`rpk group describe triage-<lane>`: a member, and its partitions). Restart the worker: it re-reads from the committed offset, skips what it already stored, and commits past it. A failed or late commit after a rebalance fires this on an idle lane; the restart clears it too |
| Worker down | No results from one lane, and its lane-age alert cannot fire, because the dead worker exports nothing | `triage_lane_oldest_record_timestamp_seconds{lane}` (worker): each worker sets its lane series to 0 at start, so a missing series means a dead or unscraped worker, not an idle one | `TriageWorkerDown`: `absent(triage_lane_oldest_record_timestamp_seconds{lane="cve.priority"}) or absent(triage_lane_oldest_record_timestamp_seconds{lane="cve.standard"})` for 2m (two of Prometheus's default 1m scrapes, so one missed scrape does not page). It fires only when every replica of a lane is down, and the 2m assumes the default scrape interval | `make ps`; `docker-compose logs worker-priority` or `worker-standard` says why it stopped. A worker that exits at start names the setting to fix ("At start" in [Outages and re-triage](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-outages-and-re-triage)) |
| Dead letters | A lane CVE gets no row (`make drill-status`: "lane CVEs without a row") | `triage_records_total{outcome="dlq"}` (worker); `triage_results_dead_lettered` (Connect, results sink) | `TriageDeadLetters`: `increase(triage_records_total{outcome="dlq"}[1h]) > 0`; `ResultsDeadLettered`: the same for `triage_results_dead_lettered` | Read the causes: `docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'`. Fix by cause ([Dead letters by cause](#dead-letters-by-cause)), then `make replay-dlq`. An alert the webhook rejected is in neither counter (P1 alert rejected, below); `make drill-status` prints the topic total as `dlq=` |
| Connect down | No Connect alert can fire: P1 alerts held, results dead letters, feed outages all stay silent | `up{job="triage", instance="connect:4195"}` (Prometheus, per scrape target) | `ConnectDown`: `up{job="triage", instance="connect:4195"} == 0 or absent(up{job="triage", instance="connect:4195"})` for 2m | `docker-compose ps connect` and `docker-compose logs connect`: a failed start names the stream and line. Restart it (`docker-compose up -d connect`): the consumer groups resume from their commits and the NVD poll from its cursor row, so nothing is lost. If Connect is up, the scrape config lost the target or renamed the job: put back the job `triage` with `connect:4195` |
| P1 alert rejected | A P1 reached nobody | `triage_alerts_dead_lettered` (Connect) | `P1AlertRejected`: `increase(triage_alerts_dead_lettered[1h]) > 0` | The connect log says "alert for <CVE> dead-lettered: webhook rejected the alert with HTTP <code>": fix the payload or the receiver (after changing `ALERT_WEBHOOK_URL` in `.env`, run `docker-compose up -d connect`; a restart keeps the old value), then `make replay-dlq` within the 14 days `triage.dlq` keeps. The record carries `dlq-topic`, so it replays once the payload is fixed. If it says "alert has no cve_id or triaged_at" instead, the record has no `dlq-topic` and `replay-dlq` skips it: the worker wrote a bad result, a bug to report with the record |
| P1 alerts held | P1 alerts are not arriving | `redpanda_lag{topic="triage.alerts"}` (Connect `redpanda` input, group `sink-alerts`) | `P1AlertsHeld`: `sum(redpanda_lag{topic="triage.alerts"}) > 0` for 2m | The connect log says "webhook answered HTTP <code>" or "webhook gave no HTTP answer". Fix the URL, token or receiver; the held alerts post on their own once it answers. After changing `ALERT_WEBHOOK_URL` in `.env`, run `docker-compose up -d connect`; a restart keeps the old value. `triage.alerts` keeps 14 days |
| Stuck KEV rerun | A CVE added to the KEV list keeps its old priority | `kev_reruns_not_landed{stopped}` (Connect, read once per KEV poll): KEV reruns retriage has claimed whose result has not landed. `stopped="true"` once retriage has used its round of 5 sends and refuses the next. `kev_rerun_count_failures` counts a count that failed | `KEVRerunStopped`: `kev_reruns_not_landed{stopped="true"} > 0`; `KEVRerunCountFailing`: `increase(kev_rerun_count_failures[1h]) > 0` | `make drill-status` lists them under "KEV reruns not landed". Fix the cause (dead letters above), then `make retriage-all`. `stopped="false"` above 0 is a rerun still on its schedule. A failing count is in the connect log ("KEV rerun count failed") |
| Stale inventory | Results match the inventory from before the last `graph-load` | `triage_inventory_reload_failures_total{step}`, `triage_inventory_loaded_timestamp_seconds` (worker) | `TriageInventoryReloadFailed`: `increase(triage_inventory_reload_failures_total[1h]) > 0` | The worker log says why the reload failed. Fix the files, then re-run `graph-load` (`make up` and `make up-offline` do); the workers take it at their next batch. After each load, every worker's `triage_inventory_loaded_timestamp_seconds` must be later than the load. `scan all` prints how many manifests no parser reads (listed under `unread` in `scan.json`, each logged at WARN), and the worker logs call-path findings that tie to no inventory asset at WARN; either means the inventory is short, not stale. |
| Prompt change | Results made with an older prompt stay as they were | none | none (re-triage is manual by design) | After an upgrade that bumps the prompt version, run `make retriage-all` |
| NVD outage | No new CVEs; Connect logs "NVD poll failed, the window will be retried" | `nvd_poll_failures` (Connect) | `NVDPollFailing`: `increase(nvd_poll_failures[1h]) > 0` | Nothing is lost: the cursor stays and each poll retries the same window, then catches up poll by poll. A single failure, an NVD error or a window that moved between pages, is retried on the next poll (`NVD_POLL_INTERVAL`, 2m): if the connect log shows no failure after it, nothing to do; the alert clears an hour after the last failure. Otherwise check that `NVD_URL` answers from the Connect container |
| EPSS outage | Records route on the other signals; review results say "EPSS was unavailable when the record was routed … check the score" | `enrich_epss_failures` (Connect) | `EPSSLookupFailing`: `increase(enrich_epss_failures[1h]) > 0` | Check that `EPSS_URL` answers from the Connect container. Once it is back, `make reroute` sends the records ignored during the outage through routing again. What the outage does to records is in [Outages](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-outages-and-re-triage) in the design notes |
| KEV feed outage | New KEV adds are not flagged | `kev_fetch_failures` (Connect) | `KEVFetchFailing`: `increase(kev_fetch_failures[1h]) > 0` | Each run reads the whole snapshot, so the next good run heals it. Check that `KEV_URL` answers from the Connect container |
| KEV entry without a CVE id | A CVE on the KEV list is not flagged | `kev_invalid_ids` (Connect) | `KEVInvalidIDs`: `increase(kev_invalid_ids[1h]) > 0` | The connect log names the entry ("KEV entry dropped, cveID is not a CVE id"). The snapshot is CISA's: the next run that carries a valid id heals it. Nothing to fix here unless the id pattern (`^CVE-[0-9]{4}-[0-9]{4,}$`) is wrong |
| KEV entry withdrawn | A CVE CISA took off the KEV list still shows `exploited`, and stays P1 where KEV made it P1 | `kev_withdrawn` (Connect, read once per KEV poll): kev rows the latest snapshot no longer lists. `kev_withdrawn_count_failures` counts a count that failed | `KEVWithdrawn`: `kev_withdrawn > 0`; `KEVWithdrawnCountFailing`: `increase(kev_withdrawn_count_failures[1h]) > 0` | The connect log names them ("KEV entries no longer in the catalogue: <ids>"). Ingest only adds, so the flag stays until a person acts: check each CVE on CISA's catalogue, delete its row (`docker-compose exec -T postgres psql -U postgres -d triage -c "DELETE FROM kev WHERE cve_id = '<CVE>'"`), then `make retriage-all`, which re-runs the model only where the KEV flag changed. While the count fails (the connect log says "KEV withdrawn count failed"), `kev_withdrawn` keeps its last value and `KEVWithdrawn` cannot fire. Only the KEV poll writes the `kev` table, from CISA's current list, so a replay of `kev.events` does not bring the row back (it can only queue a re-triage, which reads the table and leaves the CVE unflagged); a row that does come back, such as from a database restore, is counted by the next poll's `kev_withdrawn` and fires the alert again, so it is not silent |
| Record routing could not process | A CVE never reaches a lane | `enrich_record_errors` (Connect) | `EnrichRecordErrors`: `increase(enrich_record_errors[1h]) > 0` | The connect log says "could not enrich <CVE>", and the record carries the error in its `enrich-error` header (in `cve.ignored`, with `ignored_reason: processing_error`). Fix the cause, then `make reroute` |

Re-triage is manual: `make reroute` and `make retriage-all` never run on a schedule. How outages are waited out, the KEV rerun schedule and what each drill showed: [Operations runbook](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#operations).

### Dead letters by cause

Read them with `docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'`. By the `dlq-error` header:

| `dlq-error` | What to do |
|---|---|
| `decode record: …` | Not a valid NVD record, and a replay sends it straight back. Find its writer from `dlq-topic`, `dlq-partition` and `dlq-offset`; do not replay it |
| `model call: status 4xx …` or `status 5xx … so this record makes the model server fail` | The model refuses this record. Fix the cause, then `make replay-dlq`. A prompt over the context is never dead-lettered: raise `OLLAMA_CONTEXT_LENGTH` or lower `FETCH_MAX_CHARS`, then `make retriage-all` |
| `… canary failed too, so the server is down` or `model unavailable: circuit breaker open` | Held through every outage round. `make replay-dlq` once the model is steady |
| `result does not match the triage schema`, or a Postgres error ending `(SQLSTATE 22…)` or `(SQLSTATE 23…)` | A bug: report it with the record, replay after the fix |
| `webhook rejected the alert with HTTP …` | Fix the webhook first: while it still rejects, each replay posts the alert again and dead-letters it again. Then `make replay-dlq` |
| `produce for <topic>[<partition>]@<offset> to <topic>: …` (record too large or invalid) | The broker refuses this record's output, so a replay fails the same way |

`make replay-dlq` copies every record dead-lettered before the run started back to the topic it came from. A record that fails again stops the run; fix that cause and run it again.

### Prometheus beside the stack

`docker-compose -f docker-compose.yml -f ops/prometheus.compose.yml up -d prometheus`, then http://127.0.0.1:9090/alerts lists every rule and its state. It scrapes the three targets as job `triage` (`ops/prometheus.yml`) and loads `ops/alerts.yml`. `make drill-model-down` turns `TriageModelDown` to firing within two minutes at the default 1m scrape and evaluation intervals; keep the model down more than a minute, since the breaker closes within 15 s of its return (`BREAKER_COOLDOWN`). Sending alerts on needs an Alertmanager, not included.

### Failure drills

`make drill-<name>` breaks one thing on the running stack and prints what it expects next to what it saw (`scripts/drills.sh`): `status`, `worker-kill`, `connect-kill`, `postgres-down`, `redpanda-restart`, `model-down`, `poison`, `p1-alert`, `kev`, `ssrf`, and `pprof` (start with `PPROF_ENABLED=true`). `model-down` stops the bundled Ollama; to take away another endpoint, pass the two commands. For the host's Ollama app on a Mac (`osascript -e 'quit app "Ollama"'` does not work: with a model loaded the app keeps serving):

```sh
MODEL_STOP='pkill -f /Applications/Ollama.app/Contents/MacOS/Ollama; pkill -f "Ollama.app/Contents/Resources/ollama serve"; while curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' \
MODEL_START='open -a Ollama; until curl -s -m 1 http://127.0.0.1:11434/ >/dev/null; do sleep 1; done' \
make drill-model-down
```

## How it works

1. **Ingest.** Connect polls NVD for records modified since its cursor and writes them to `cve.raw`; it saves the cursor only after the write, so a crash polls the same window again. It also reads CISA's KEV list into `kev.events`.
2. **Enrich and route.** Connect looks each record up in the `inventory_keys` table, asks EPSS when the lane still depends on it, and sends the record by fixed rules to `cve.priority`, `cve.standard` or `cve.ignored` (`connect/streams/enrich_route.yaml`). No model is involved, and an ignored record costs nothing more.
3. **Triage.** One Go worker per lane runs the model steps: route (is this about something we run?), extract (affected and fixed versions, preconditions, each with a quote), check every quote against the sources, then decide a priority inside the rule bounds.
4. **Store and alert.** The results sink writes each result to Postgres, keeping it only if it is not older than the stored one. The alerts sink posts to the webhook each time a CVE becomes P1.
5. **Re-triage.** When a CVE already triaged is added to KEV, `retriage` sends its stored record back to `cve.priority`.

Services, topics and schema migrations: [Operations runbook](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-services). Design choices and their alternatives: [Design and tradeoffs](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#design).

### Hosted model, one call

Off by default. `TRIAGE_MODE=single` replaces the route, extract and decide calls with one call, for a model large enough to hold the whole task. Any OpenAI-compatible endpoint works; no model is named here on purpose. The code checks the answer the same way (quotes, versions, inventory, hard bounds), as listed in [Hosted model, one call](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-hosted-model-one-call) in the design notes. For an endpoint that refuses `max_tokens` or a temperature, add `LLM_MAX_TOKENS_FIELD=max_completion_tokens` or `LLM_OMIT_TEMPERATURE=true`.

```sh
TRIAGE_MODE=single LLM_BASE_URL=https://<endpoint>/v1 LLM_API_KEY=<key> LLM_MODEL=<model> \
  LLM_REASONING_EFFORT=omit LLM_MAX_CONCURRENCY=4 LLM_MIN_CONTEXT=0 make up-offline
```

### Beyond the brief (off by default)

These exist for one reason: reachability is what lets a CVE become P1 without being on KEV. Each is described in [Inventory and scanning](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#inventory).

- **The repository check:** the inventory read from lockfiles, SBOMs and images; OSV ties exact package versions to CVEs; `scan reach` (govulncheck) says whether Go code calls the vulnerable function. The inventory scan runs at every start; the rest is off until its setting is given.
- **The name-only rule:** a match that rests only on a scanned package with no vendor goes to review, never published on its own. Decided: kept as shipped, because publishing on a name alone is the riskier mistake.
- **The breaking-change verdict:** version rules first, then the fixed version's release notes read by the model; it changes the fix action, never the priority.
- **Proposed fixes:** the one-line manifest bump for a non-breaking fix, as a dry-run diff, and a pull request only when `FIX_REPO` and `GITHUB_TOKEN` are both set.
- **The dependency graph:** several repositories joined in Postgres, for the blast radius of each CVE.

## Evaluation

The labelled rows, how each label was decided and checked against vendor sources, and the dev/test split are in [`eval/README.md`](eval/README.md). Their owner reviewed the labels on 14 December 2026 and the status now says reviewed. The first run below was measured on the reviewed labels; the others were measured before the review, while the labels were still marked draft.

Run `make inventory` first: the labels name assets the scan produces.

```sh
go run ./cmd/eval score -mode multi -model <model>                     # the whole triage on the labelled rows
go run ./cmd/eval score -mode single -model <model> -base-url https://<endpoint>/v1 -price-in <in> -price-out <out>
go run ./cmd/eval pairs -model <model>                                 # the "same package?" decider, eval/name_pairs.json
go run ./cmd/eval breaking [-model <model>]                            # the breaking-change verdict, eval/breaking_rows.json
```

Cost per CVE = (tokens in x price in + tokens out x price out) / 1,000,000, from the tokens the endpoint reports; prices are per million tokens. Not run against a hosted endpoint here: no key was available.

What has been measured, each on the labels and prompts of its day, so the runs are not comparable with each other:

- **Multi mode at an 8,192-token context, reviewed labels** (14 December 2026, `cmd/eval` at commit 5cb5d9a, `gemma4:e4b-it-q4_K_M` on the host's Ollama app with its context set to 8,192, reasoning off, the 102 dev rows, the recorded advisory pages; prompts v5.7 + `link-v6` + `breaking-v3` + `notes-v3` + `fixline-v2` + `bounds-v1` + `precondition-v1`): of the 8 rows labelled P1, 7 came out P1; the eighth, CVE-2026-110264, came out P2 again, which the labels accept. 5 rows labelled P4 came out P1: 2 the labels accept (CVE-2023-34048 and CVE-2023-4966) and 3 they do not, all 3 sent to a person in review: CVE-2022-0543 (matched by name only) and CVE-2024-21762 and CVE-2024-55591 (on KEV, the firewall `fw-edge` 7.4.4 read as not affected, which a check asks a person to confirm; both came out P4 in run A below). Acceptable priority 81% (83/102), exact 51%, affected 91%, fixed versions 57%; 73 published (acceptable 82%, exact 52%), 28 sent to review, 1 extraction failed, none refused as too long; 4.4 calls and 24.2 s per CVE. The prompts changed since run A below too, so the difference is not the review alone.
- **Multi mode at an 8,192-token context** (14 December 2026, `gemma4:e4b-it-q4_K_M` on the host's Ollama, reasoning off, the 102 dev rows, draft labels; prompts v5.5 + `link-v5`, both changed since), run A with the recorded advisory pages and run B without: of the 8 rows labelled P1, 7 came out P1 in each run; the eighth (CVE-2026-110264, GitLab, CVSS 10, not on KEV) came out P2, which the labels accept: without KEV, a P1 needs a call path from our code, and that ceiling is kept on purpose. In each run 3 rows labelled P4 came out P1: 2 the labels accept (CVE-2023-34048 and CVE-2023-4966, on KEV, with a version that cannot be compared) and 1 they do not (CVE-2022-0543, on KEV but matched by name only, so it went to a person in review). Acceptable priority 84% (A) and 82% (B), exact 55% and 54%, fixed versions 57% and 79%; 26 and 40 sent to review; none refused as too long, where a run at Ollama's 4,096-token default refused 12. Figures and the 4,096-token run: [Confidence: named checks](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#d-confidence-named-checks-not-a-score-11-december-2026) in the design notes.
- **Multi mode** on the labels and split of 12 December 2026 (`qwen3.5:4b`, reasoning off, prompts v5.1 + `link-v3` + `breaking-v2`, the 44 dev rows of the redrawn split): 4.9 calls and 20.7 s per CVE; 29 published and 15 sent to review; acceptable priority on 90% of all rows and 93% of the published ones (27 of 29), exact priority 54%, affected assets right 84%. These are draft labels, so this is a first reading, not a before and after. The labels and the prompts have changed since, so a re-run today gives different numbers.
- **Single against multi**, with the local 4B model on the draft labels (43 dev rows, prompts v4; not re-run after the v5 wording change): single mode took 9.0 s and 1.4 calls per CVE against 12.0 s and 4.1 calls for multi, with the same extraction accuracy and a weaker priority (46% exact against 58%). Measured against an older inventory, older labels and the split of 10 December 2026. The tables are in [Prompts, measured on the labelled set](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#d-prompts-measured-on-the-labelled-set-10-december-2026).
- **The default model's text-only build** (`make model-text`, on the Mac, 13 December 2026, 44 dev rows): priority acceptable on 41 of 44 and exact on 31, as the published tag scored, at 24.4 s per CVE against 14.2 s, because without the draft model there is no speculative decoding.

The "same package?" and "breaking change?" scores: [How the extras were evaluated](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-how-the-extras-were-evaluated) in the design notes. The [failure drills](#failure-drills) test the pipeline's behaviour, not the model's answers.

## Capacity and limits

Every figure below starts from the two measured runs under Speed, in [Model servers](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-model-servers) in the design notes: 141 and 283 s per CVE, wall clock, on the bundled CPU server at `LLM_MAX_CONCURRENCY=1`, both workers sharing the one server. Five CVEs a run is a small sample.

- **One model slot** serves 86,400 / 283 = 305 to 86,400 / 141 = 612 CVEs a day. The model runs once per routed CVE, not per repository. Multi mode made 4.9 calls per CVE in the 12 December dev run (see [Evaluation](#evaluation)); a faster endpoint moves the per-CVE time, not the shape of this sum.
- **Arrivals.** Routed CVEs a day = ρ(R) x NVD records modified a day + KEV adds. ρ(R) is the share of NVD records that match the inventory of R repositories and so reach a lane (`enrich_route.yaml`); the rest are ignored by rule at no model cost. Counted on 12 December 2026: about 1,382 NVD records modified a day; KEV adds averaged 1.3 a day over the last 90 days. So one slot keeps up while ρ(R) stays under 305 / 1,382 = 22% (slow end) to 612 / 1,382 = 44% (fast end). ρ(R) was measured four times, each on the seed inventory of its day:
  - (487 + 59) / 2,245 = **24.3%**: the first 2,245 live records of the 10 December drills, the day after Microsoft's monthly batch, before the vendor rule ([Found by the failure drills](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#d-found-by-the-failure-drills-10-december-2026), "A vendor name alone"). 0.243 × 1,382 + 1.3 = 337 a day, 32 over the slow end's 305: s = 32 / 305 = 10.5%, so the lane-age alert fires on day 1 / 0.105 ≈ 10. Under the fast end's 612.
  - At least 237 / 2,000 = **11.9%**: a later 26-hour window, also of 10 December and the day after the batch, after the vendor rule (same section, "a vendor hit needs a signal"; only the standard lane is counted there). 0.119 × 1,382 + 1.3 = 166 a day, 54% of the slow end.
  - 4 / 200 = **2.0%** (Wilson 95% interval 0.8% to 5.0%): one day of live NVD records on Sunday 13 December, with the vendor rule. 0.020 × 1,382 + 1.3 = 29 a day; the interval's top, 5.0%, gives 70.
  - 112 / 1,197 = **9.4%** (Wilson 95% interval 7.8% to 11.1%): one full weekday of live NVD records, Friday 11 December 2026 (lastModified 00:00 to 24:00 UTC), with the vendor rule, both lanes counted (52 priority, 60 standard), replayed through the current `enrich_route.yaml` on 14 December; one more record would have reached a lane on the day itself (the 30-day age rule counts from the run), still 9.4%. 0.094 × 1,382 + 1.3 = 131 a day, 43% of the slow end's 305 and 21% of the fast end's 612; the interval's top, 11.1%, gives 155.

  The share follows the inventory and the day: a vendor's patch batch alone lifted it past the slow end once.
- **Repositories** matter only through ρ: a repository that adds no new package names adds no model work.
- **Past capacity** the lanes queue in Redpanda and nothing is lost: the lanes are never expired or trimmed, so they grow by 2,233 B a routed record, about 24 MB a year at 29 a day (ρ 2.0%) and about 275 MB a year at 337 a day (ρ 24.3%), and each `make retriage-all` adds one record per stored CVE. Raise `LLM_MAX_CONCURRENCY` only when the endpoint serves calls in parallel.
- **When the lane-age alert fires.** Capacity is counted per day, so a record that has waited more than a day means the lane did not clear a day's arrivals in a day. When arrivals run a share s over capacity, the backlog grows by s × capacity a day, so the wait on day d is s × d days and the alert fires on day 1/s (day 2 at 50% over, day 10 at 10% over). A vendor's monthly batch of hundreds of CVEs can also trip it for a day or two and clear on its own.
- **KEV adds.** A KEV add for a CVE triaged before costs no NVD call: the stored record is sent back, and a rerun that never lands stops after one round of 5 sends (see [Outages and re-triage](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#o-outages-and-re-triage) in the design notes). A KEV add with no stored record is fetched from NVD on a backoff (1, 2, 4, 8, 12 hours, then 1 hour again) for `KEV_RECENT_DAYS` (14) days, which can run into a 15th as KEV dates are days: at most 64 calls for each such CVE in 14 days, 69 in 15, against 336 to 360 at one call an hour.
- **The next 10x.** Take 3,050 routed CVEs a day: ten times what one slot serves at the slow end (305), not ten times a measured ρ(R): the three measurements above span 2.0% to 24.3%, so a 10x sized on any one of them says more about that day than about the next. That needs 3,050 × 283 / 86,400 = 10 slots at the slow end and 3,050 × 141 / 86,400 = 5 at the fast end. The model breaks first. The next limits, in order:
  1. **Partitions.** Each lane has 3 partitions, and a worker keeps one record in flight per partition (`internal/kafka/consumer.go`, `processPartition`). The standard lane holds each model call while the priority lane has records left (`YIELD_TO_GROUP_ID` on `worker-standard`), so the two lanes keep about 3 model calls going, not 6. 3 slots serve 3 × 86,400 / 283 = 916 CVEs a day at the slow end (30% of 3,050) and 3 × 86,400 / 141 = 1,838 at the fast end (60%). So the partitions cap the work before even the 5 slots of the fast end are used.
  2. **One worker per lane** ([design notes](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#design), "One worker per lane") keeps a lane at those 3.
  3. **The caches.** The "same package?", release-notes and "breaking change?" caches are capped at 1,024 entries each (about 12 MiB in all) but live in one process, so a second replica repeats their model calls.

  What I'd change: more partitions on the lanes, at least one per slot, with `LLM_MAX_CONCURRENCY` raised to match an endpoint that serves calls in parallel; then the caches moved to Postgres.

### Not covered

- The board and API have no login. Only the API is published, on 127.0.0.1.
- A failed webhook post logs `ALERT_WEBHOOK_URL` with its path in the connect logs: Connect 4.122.0 redacts only the userinfo and the query, and a Slack-style webhook keeps its secret in the path. Restrict who reads those logs.
- The database passwords in `.env.example` are dev defaults: set the five `*_PASSWORD` values in `.env` before using a shared host.
- Reachability covers Go only ([Reachability](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-reachability) in the design notes).
- Lockfiles and names the scan misses are listed under "Known misses" in [Where the inventory comes from](https://claude.ai/artifact/URsCXwMRr9srsh3WvBMAZB#i-where-the-inventory-comes-from) in the design notes.
- Real pull requests have been tested against a stand-in server only, never against GitHub.
- An existing Redpanda cluster: compose sets `KAFKA_BROKERS` and `REDPANDA_BROKERS` to the bundled `redpanda:9092`. The workers read `KAFKA_TLS` and `KAFKA_SASL_*` (SCRAM-SHA-256), but compose does not pass them, the Connect pipelines have no TLS or SASL settings, and neither was tested against a secured cluster.

## Developer workflow

Needs Go on the host (the version in `go.mod`) and Docker for the Connect tests. `make test` and `make lint` build `seed/inventory.json` first, which Connect reads.

| Command | What it does |
|---|---|
| `make test` | `make test-go`, then `make test-connect` |
| `make test-go` | `go test -race -count=1 ./...`. Set `TEST_DSN` to a Postgres superuser DSN to include the store and sink SQL tests; they work in their own schema (`cvetriage_test`) and leave other tables alone |
| `make test-connect` | The Connect unit tests under `connect/tests/`, in the pinned Connect image |
| `make lint` | gofmt, `go vet`, golangci-lint v2.16.0 with its default linters and Connect lint of every pipeline and tool. `.golangci.yml` has no exclusions and no baseline, so every finding fails. Run `make tools` once if it is missing |
| `make e2e` | End-to-end checks (`e2e/`) on a live stack of its own (compose project `uc1-e2e`): offline first start, KEV precedence, an EPSS outage, the model-down and poison drills with `replay-dlq`, live mode with NVD unreachable, and your own repository. Needs the model on the host's Ollama at an 8192-token context and Docker with about 11 GiB; about 6½ minutes with the model already on the host (measured 14 December 2026, Mac GPU). Not in CI |
| `make tools` | Builds the pinned golangci-lint (v2.16.0) into ./bin with go install, downloading it through the Go module proxy. make lint and the pre-commit hook use ./bin first, else golangci-lint on PATH |
| `make hooks` | Opt-in pre-commit hook: gofmt and golangci-lint on the staged Go packages; links .git/hooks/pre-commit and leaves core.hooksPath alone, so the secrets hook still runs |

CI (`.github/workflows/ci.yml`) runs `make lint`, `make test` (with the SQL tests against a Postgres 16 service container), `govulncheck ./...` and `promtool check rules` on `ops/alerts.yml` plus `promtool test rules` on `ops/alerts_test.yml` (the pinned `prom/prometheus` image) on every push, and on pull requests into `feature/merge-reach-confidence` or `main`. It installs the same golangci-lint, checked against its release checksum. It does not run the model, the evaluation or `make e2e`.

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
| `cmd/` | One folder per binary (`worker`, `api`, `migrate`, `eval`, `scan`). Each `main.go` only loads config and wires packages together. |
| `internal/` | All Go packages. Each has a `doc.go` stating its single job. Types in `cve`; pure logic in `triage` and `match`; one adapter per external system in `llm`, `fetch`, `kafka`, `store`; the repository manifest reader in `scan`; shared plumbing in `config`, `ops`, `retry`; glue in `worker` and `api`. |
| `internal/ops` | Health (`/healthz`: the process is alive), readiness (`/readyz`: its dependencies answer), metrics and (with `PPROF_ENABLED=true`) Go's profiler, all on the internal ops port only. Grab a CPU profile with `go tool pprof "http://127.0.0.1:<ops port>/debug/pprof/profile?seconds=20"`; `heap`, `goroutine`, `block` and `mutex` are under the same path. |
| `internal/graph` | The dependency graph: `graph.go` builds nodes and edges from scan results, `store.go` loads them into Postgres and answers the three questions, `keys.go` builds Connect's lookup keys. |
| `connect/` | Redpanda Connect configuration. `resources.yaml` holds shared caches and rate limits. |
| `connect/streams/` | one file per pipeline: two ingest pipelines, enrich-and-route, re-triage, the KEV rerun count and two sinks. Run together in streams mode. |
| `connect/offline/` | Replacement ingest pipeline that replays the recorded NVD sample when NVD is unreachable. |
| `connect/tools/` | One-shot Connect configs that are not streams: `replay_dlq.yaml`, behind `make replay-dlq`; `resend.yaml`, behind `make reroute` and `make retriage-all`. |
| `connect/tests/` | Unit tests for the Bloblang mappings. |
| `scripts/` | `drills.sh`, the failure drills; `lib.sh`, its helpers; `fixtures/`, two made-up CVE records the drills send; `preflight.sh`, the memory check before `make up`. |
| `ops/` | `alerts.yml`: the Prometheus alert rules for the table under Operating it, checked by `internal/ops/alerts_test.go`; `alerts_test.yml`: promtool's unit tests for two of them, run in CI with `promtool check rules` and `promtool test rules`; `prometheus.yml` and `prometheus.compose.yml`: an opt-in Prometheus that loads them ([Prometheus beside the stack](#prometheus-beside-the-stack)). |
| `db/` | `migrations/`: the versioned Postgres schema (tables, history trigger, grants), applied by goose on every start. `roles.sh`: the four database roles and their passwords. |
| `eval/` | The labelled evaluation set (`labels.json`, a draft until its status says reviewed) and a second set (`labels.fable.json`), model-made on the 65 scored rows labelled before 13 December 2026 and carrying the same hand labels as `labels.json` on the 88 added that day; `labels.json` takes its primaries on 12 rows and keeps the vendor-checked ones on the rows settled from vendor advisories (see [`eval/README.md`](eval/README.md)). Scored with `go run ./cmd/eval score`. |
| `seed/` | Data shipped with the repo: the software inventory, a recorded NVD sample for offline runs, the demo fixtures and `sample-repo/`, manifests for `scan inventory`. |
| `.githooks/` | `pre-commit`, linked by `make hooks`. |
| `.github/workflows/` | CI (`ci.yml`); see [Developer workflow](#developer-workflow). |
