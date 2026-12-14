# CVE exposure triage

New CVEs arrive faster than a team can read them, and most do not touch the software it runs. This stack reads new and changed CVEs from NVD, keeps the ones that could touch your software, and has a small local model read each advisory and say what is affected. Fixed rules bound the priority the model may give, so a wrong answer cannot hide an exploited flaw in a product you run. Results land in Postgres and on a board; each P1 is posted to a webhook.

```
NVD, CISA KEV ──> Redpanda Connect ──> cve.raw ──> Connect: enrich + route ──> cve.priority / cve.standard / cve.ignored
                                                                                   │
                                              Go worker: route, extract, check quotes, decide (local model)
                                                                                   │
                         board + JSON API <── Postgres <── Connect sink <── triage.results      triage.alerts ──> webhook
```

## What you will see

`make demo` scans three small fixture repositories (`seed/repos/`), starts the stack and replays 11 recorded NVD records. The one to follow is CVE-2021-38561, a flaw in `golang.org/x/text`:

1. **By name it would be dropped.** NVD's record names no product ("n/a") and is from 2022, so the name rules alone ignore it.
2. **The reachability check finds it.** govulncheck ran on each Go repository: `payments` pins 0.3.5 and calls `language.Parse`; `search` pins 0.3.6 and never calls it. That ties the CVE to us, so it reaches a worker.
3. **The blast radius.** The worker asks the graph who holds the package: both repositories, each with its owner, service, version, reachability verdict and fixed version.
4. **The fix.** For each repository, the one `go.mod` line the upgrade changes, and whether the upgrade looks breaking. A proposal only: no pull request is opened unless `FIX_REPO` and `GITHUB_TOKEN` are set.
5. **The detail page.** Open the CVE on the board (http://127.0.0.1:8080/): what the advisory says, the quoted evidence, the blast radius, the proposed change and the history.

With `make demo`, five of the eleven reach a worker: CVE-2021-38561; Jinja2's CVE-2024-22195, tied to `reports` by OSV; FortiOS's known-exploited CVE-2025-59718 (priority lane); OpenShift's CVE-2025-4437; FortiWeb's CVE-2026-142383. The other six are ignored by rule. The scan covers `seed/repos/` only, so the Contao and protobuf.js records, whose packages are in `seed/sample-repo/`, are ignored here; `make up-offline` sends them to the priority lane.

Then break something on purpose (see [Failure drills](#failure-drills)):

- `make drill-kev` puts an already-triaged CVE on the known-exploited list. It is fetched again, re-triaged with `kev=true` and reason `kev_added`, and one alert reaches the webhook stand-in (`docker-compose logs webhook`).
- `make drill-model-down` stops the model. The breaker opens, records wait in their lane, nothing is dead-lettered, and work resumes by itself when the model is back.

## Run it

Needs Docker with 11 GiB of memory for its VM (`colima start --memory 11`, or Resources > Memory in Docker Desktop), `docker-compose` (or `docker compose`) and `make`; `make up` checks the memory first. Why 11: the memory caps of the services that keep running add up to 10,588 MiB (ollama 7g, redpanda 1500m, postgres and connect 512m each, the two workers and the API 256m each, the webhook stand-in 128m), and the VM keeps some for itself (colima set to 10 GiB reports 9.69 GiB to Docker): 10.34 + 0.31 = 10.65 GiB, rounded up to 11. The caps are ceilings, not use; in a smaller VM the stack can start, but a busy model and a busy broker together can run the VM out of memory, and its kernel then kills a process. `make up` and `make up-offline` stop before starting anything when Docker reports less than the 10,588 MiB of caps, and print the command to raise it. No Go toolchain is needed: the scan in `make demo` runs in the `golang:1.27` image. On colima or Docker Desktop, clone somewhere under your home directory; only that is shared with the VM by default.

Clone this repository and `cd` into it, then:

```sh
make demo              # scan the three fixture repositories, then start the stack offline with the results loaded
open http://127.0.0.1:8080/    # the board; Redpanda Console is on http://127.0.0.1:8081/
```

`make demo` is `make repo-graph` (run in the Go image, as your user) followed by `make up-offline` with the graph's files set, the same two commands as in [Several repositories](#several-repositories-the-dependency-graph). The scan needs the network: the Go module proxy, vuln.go.dev and api.osv.dev. `make up-offline` alone starts the same stack without the scan, on the inventory of `seed/sample-repo`.

Without the steps in [Use it on your own software](#use-it-on-your-own-software), the stack triages against a sample company's inventory.

What to expect:

- **First start:** the model download (about 6.6 GB) decides it. Measured with the earlier 3.3 GB model: every service healthy 4 min 36 s after a clean start, 4 min 30 s of which was the download at 12 MB/s. Not yet measured with the 6.6 GB model. Later starts take under a minute.
- **The board stays empty at first:** a CVE appears only when its triage finishes. On the bundled CPU model the five demo CVEs took 141 to 283 s each, and the last of them landed 23.6 minutes after the workers started in the slower run (Speed, below). Until then `make drill-status` shows the lane backlog.
- **Offline mode** replays 11 recorded CVEs (`seed/nvd_demo.json`, one per routing path; see `seed/README.md`), so the run does not depend on NVD. Five of them reach the model; six are ignored by rule and never appear on the board. Three of the six, the code-scan and OSV cases, reach the standard lane when `REACH_PATH` or `VULNS_PATH` names their report, as `make demo` sets them. A record's age is measured from when the page was recorded (9 December 2026), not from today, so the set routes the same on any day. Offline mode also skips the catch-up that fetches recently exploited CVEs from NVD (`KEV_RECENT_DAYS`); the known-exploited list itself is still downloaded from CISA. `NVD_SAMPLE_PATH=/seed/nvd_sample.json make up-offline` replays the full 60-record recording instead. `make up` polls the live NVD API, starting two hours back.
- **Which model server:** the bundled Ollama (`LLM_BASE_URL=http://ollama:11434/v1`) with `LLM_MODEL=gemma4:e4b-it-q4_K_M-text`: the published tag's weights without the image/audio projector and draft model, which do not fit the bundled server's 7 GB limit. `model-pull` builds it on the first start. It runs on CPU inside the Docker VM (see Speed below). Leave `LLM_MAX_CONCURRENCY` at its default of 1: Ollama serves one call at a time, and the two workers already fill it.
- **The host's Ollama, opt-in (the GPU on a Mac, where Docker cannot use it):** `ollama pull gemma4:e4b-it-q4_K_M`, run Ollama with at least the bundled server's context, `OLLAMA_CONTEXT_LENGTH=8192 ollama serve` or the context slider in the Ollama app ([Ollama context length](https://docs.ollama.com/context-length)), and set four lines in `.env`: `LLM_BASE_URL=http://host.docker.internal:11434/v1`, `LLM_MODEL=gemma4:e4b-it-q4_K_M`, `LLM_FALLBACK_URL=http://ollama:11434/v1` and `LLM_FALLBACK_MODEL=gemma4:e4b-it-q4_K_M-text`. Each worker then asks the host whether it lists `LLM_MODEL`. If it does not answer within 5 s or lacks the model, the worker uses the bundled Ollama with the fallback model, which `model-pull` stocks on the first start even when the host serves the model. Each worker logs its choice and the reason (`model endpoint chosen`). It chooses once, at start: if that server goes away later, records wait until it is back (the circuit breaker), and `docker-compose restart worker-priority worker-standard` chooses again.
  - **Context:** the worker sizes its prompts for the bundled server's 8k (`FETCH_MAX_CHARS`). Ollama's default below 24 GiB of VRAM is 4k, which refuses the longer prompts with status 400 and dead-letters those records (3 of 5 in the run under Speed). So at start each worker loads its model through Ollama's own API and reads the context the server runs it with (`/api/ps`). Below `LLM_MIN_CONTEXT` (default: the bundled server's `OLLAMA_CONTEXT_LENGTH`), the worker refuses to start and names the setting to raise; no record is read. Set `LLM_MIN_CONTEXT=0` for an endpoint that is not Ollama.
  - **colima:** nothing to set. Ollama listens on 127.0.0.1:11434 by default ([Ollama FAQ](https://docs.ollama.com/faq)), and colima forwards `host.docker.internal:11434` from the VM to it: measured from the VM with the Mac's Ollama on 127.0.0.1, listing the models took 75 to 140 ms.
  - **Docker Desktop:** `host.docker.internal` resolves to the host ([Docker Desktop networking](https://docs.docker.com/desktop/features/networking/networking-how-tos/)). Whether it reaches an Ollama listening only on 127.0.0.1 was not tested here; if the workers log the fallback with a connection error, start Ollama with `OLLAMA_HOST=0.0.0.0` (Ollama FAQ), which also opens it to your network.
  - **Linux (Docker Engine):** `host.docker.internal` is not defined unless you add it: `extra_hosts: ["host.docker.internal:host-gateway"]` on both workers in a compose override (`host-gateway` is the host's internal IP; [docker run --add-host](https://docs.docker.com/reference/cli/docker/container/run/)). Ollama must also listen on that address, not only 127.0.0.1. Without both, the workers use the bundled Ollama.
- **Speed with the host's Ollama:** measured 13 December 2026 on an Apple-silicon Mac (Ollama on the GPU, default 4k context), offline demo: both workers chose the host; the two CVEs whose prompts fit took 34 s (3 model calls) and 40 s (6 calls) of model time, and all five were settled 85 s after `up`. The other three were refused at 4k and dead-lettered, which is why the 8k setting above is needed; a worker now refuses to start on that host instead (Context, above). Not re-measured at 8k.
- **Speed with the bundled Ollama:** CPU only, inside the Docker VM. Measured 13 December 2026 (colima, 6 CPUs, the host endpoint made unreachable on purpose): both workers chose the bundled Ollama with the -text build; all five demo CVEs were published and none dead-lettered, 23.6 minutes from worker start to the last result (283 s per CVE, both workers sharing the one server; one model call took 17 s to 3 min). An earlier run of the same build and limit (commit `19dd1ba`) published the five at 141 s per CVE. In both runs the memory limit killed `llama-server` mid-answer twice; the workers' retries covered every kill. [Capacity and limits](#capacity-and-limits) works from these two figures.
- **Container health:** a worker is `healthy` while its process is alive (`/healthz`), including while it is holding records through a model or database outage (each hold round logs a warning with the CVE and round, and counts in `triage_record_holds_total` on the ops port); the API is `healthy` only when it can serve (`/readyz`: database and its own listener). Dependency state for a worker is on `/readyz` on its ops port.
- **No `.env` is needed.** `.env.example` lists every setting compose passes to the services, with its default. The second-extraction model (`VERIFY_MODEL`, `VERIFY_BASE_URL`, `VERIFY_API_KEY`) is not passed: set it on both workers in a `docker-compose.override.yml`.

Useful commands:

| Command | What it does |
|---|---|
| `make ps` | Every service and its health |
| http://127.0.0.1:8081/ | Redpanda Console: the topics, their records and each consumer group's lag (`CONSOLE_PORT`) |
| `make logs` | Follow all logs |
| `docker-compose logs webhook` | The P1 alerts that were sent (the default webhook is a stand-in that prints them) |
| `curl -s http://127.0.0.1:8080/api/cves` | Results as JSON |
| `make drill-status` | Record counts per topic, backlog per lane, rows by status, any CVE a lane handed over that has no row, and "KEV reruns not landed": CVEs on the KEV list whose stored result was decided without KEV (see [Operating it](#operating-it)) |
| `make replay-dlq` | Once the cause is fixed, copy every record dead-lettered before the run started from `triage.dlq` back to the topic it came from. A record that fails again during the run stops it and is copied once more (with any fetched alongside it); fix that cause and run it again. For an alert the webhook rejected (`dlq-error` says `webhook rejected the alert with HTTP …`), fix the webhook first: while it still rejects the alert, each replay posts it once more and sends it straight back to `triage.dlq` |
| `make reroute` | After an inventory change (a new scan or graph load, an asset added or upgraded) has been loaded: send every stored CVE back as it was triaged, and every other CVE in `cve.raw` back through routing. The worker calls the model only where the inventory matches (or the KEV flag, or the prompt version) changed |
| `make retriage-all` | After a prompt-version bump: send every stored CVE back as it was triaged. The worker calls the model only for rows stored under another prompt version (or whose inventory matches or KEV flag changed) |
| `make migrate` / `make migrate-status` | Apply pending schema migrations (every start already does); list each migration as applied or pending |
| `make test` / `make lint` | Go and Connect unit tests; gofmt, vet, golangci-lint v2.16.0 (run `make tools` once if it is missing) and Connect lint. Need Go on the host: both build `seed/inventory.json` first, which Connect reads. More in [Developer workflow](#developer-workflow) |
| `make tools` | Builds the pinned golangci-lint (v2.16.0) into ./bin with go install, downloading it through the Go module proxy. make lint and the pre-commit hook use ./bin first, else golangci-lint on PATH |
| `make hooks` | Opt-in pre-commit hook: gofmt and golangci-lint on the staged Go packages; links .git/hooks/pre-commit and leaves core.hooksPath alone, so the secrets hook still runs |
| `make down` / `make clean` | Stop; stop and delete the data and the downloaded model |

## Reading the board

The board at http://127.0.0.1:8080/ has three columns: **P1: patch now** (published P1), **P2: patch this cycle** (published P2) and **Needs review** (everything waiting for a person, whatever its priority). Each column shows at most 50 cards. A count ending in `+` means the column is full, so the API may hold more. The page reloads every 5 seconds. An empty column says so and points to `make drill-status`.

Each card shows the CVE, its priority, an `exploited` tag when the CVE is on CISA's known-exploited (KEV) list, the product, when it was last updated, the rationale and, for a review, why a person must look. Click a card for the detail page.

**How the priority is set.** Rules bound the model:

- exploited and ours: P1;
- not ours, or a version we run is already fixed: P4;
- otherwise a P1 needs a call path from our code (`yes` under [Reachability](#reachability)), so advisory text alone tops out at P2;
- ours, but not in the configuration the attack needs: at most P3;
- template, dev-only and test-only code is capped lower (see `hard_bounds` under [Hosted model, one call](#hosted-model-one-call)).

Inside those bounds the model picks the level. When the model fails, severity and EPSS pick it.

**Checks, not a score.** There is no confidence number. A result is `published` when every named check passes. It goes to `review` when any check fails or a rule asks a person to confirm. The card and the detail page give the reason and the failed checks.

**Other statuses**, not on the board:

- `extraction_failed`: the model's answer could not be used even after one retry, so the rules set the priority.
- `low_value`: the router stopped early, because the CVE is not about a product we run and not known to be exploited (P4).

Published P3 and P4, `extraction_failed` and `low_value` are linked from the board's footer as JSON: `/api/cves?priority=P3`, `?priority=P4`, `?status=extraction_failed`, `?status=low_value`.

**The detail page** has, in order:

- The rationale, then **Needs review** and **Failed checks** in plain sentences when the result is in review, and **Checks on the answer**: each guard and its outcome.
- **Decided by:** `model` when the model's priority was used as it was; `classifier` when the classifier stood in for the model, clamped to the bounds; `rules` when the model failed or went outside the bounds. The model and prompt versions follow.
- **What the advisory says:** product, affected versions, fixed versions and preconditions.
- **Evidence:** each quote, with the field it backs and the source it came from, then the advisory links.
- **Does it affect us?** In inventory yes or no; affected and precondition met as `yes`, `no` or `unknown` (`unknown` when nothing settles it). Each matched asset shows its version, source file, `confirmed_by` (a scanner), reachability and how it was linked (`linked_by`). A name the model was asked about shows as **Same software**, **Not the same software** or **Possible match** (unsure: goes to review). A reachability `no` means no call path was found. It never lowers the priority, and it sends the result to review unless the CVE is exploited.
- **Blast radius**, when a dependency graph is loaded: every repository, service and image that holds the package.
- **Fix:** the action, then what to do:
  - `bump`: raise the package version in the manifest to the fixed one. The only action that can get a proposed diff (see [Proposed fixes](#proposed-fixes-optional-off-by-default)).
  - `upgrade`: upgrade to the fixed version by hand (a server or appliance, a distribution package, or a version that cannot be compared with ours). No diff is proposed.
  - `upgrade_needs_code_changes`: a fixed version exists, but moving to it is a breaking change. Plan the code changes first. No diff is proposed.
  - `mitigate`: no fixed version we can move to is known. Apply the advisory's workaround until one ships.

  The breaking-change verdict and who decided it follow, then the pull request link or "Pull request not opened" with the reason.
- **Proposed change:** the diff, when there is one. It is a proposal only: the manifest line changes, the lockfile does not.
- **History:** every earlier result for the CVE.

## Use it on your own software

Out of the box the stack triages for a sample company: the assets declared in `seed/infrastructure.json` and the manifests in `seed/sample-repo/`. To make it yours, put two things under `seed/` (the one folder the containers mount) and point the one-shot `inventory` service at them. Leave `seed/infrastructure.json` as it is: `make test`, `make lint` and the eval labels read it.

1. **Your declared assets** (appliances, platforms and servers no lockfile lists), in a file of your own such as `seed/my-assets.json`, in the same format (`notes` and `aliases` are explained in `seed/README.md`):

   ```json
   {
     "assets": [
       { "name": "edge-fw-01", "vendor": "Palo Alto Networks", "product": "PAN-OS", "version": "11.1.2",
         "notes": { "internet_facing": "yes" } }
     ]
   }
   ```

2. **Your code:** a checkout under `seed/`, such as `seed/my-repo/`.
3. **An override.** Compose reads `docker-compose.override.yml` beside `docker-compose.yml` by itself, as in [Proposed fixes](#proposed-fixes-optional-off-by-default). Add `"-sbom", "/seed/<file>.cdx.json"` for an SBOM ([Where the inventory comes from](#where-the-inventory-comes-from)).

   ```yaml
   # docker-compose.override.yml
   services:
     inventory:
       command: ["inventory", "-repo", "/seed/my-repo", "-merge", "/seed/my-assets.json", "-out", "/gen/inventory.json"]
   ```

4. **Your alert receiver:** set `ALERT_WEBHOOK_URL` in `.env` to your chat or pager webhook. Each CVE that becomes P1 is POSTed there; the default is a stand-in that only prints them.
5. `make up` (not `make up-offline`: its recorded CVEs were chosen for the sample). No Go is needed on the host. `docker-compose config inventory` shows the command the stack will run.

With Go on the host, [the repository check](#the-repository-check) also adds reachability and OSV: `make repo-check SAMPLE_REPO=seed/my-repo ASSETS=seed/my-assets.json SBOM= IMAGE=<an image in the local daemon>` (`SBOM=` names your SBOM, or none), then start with the line it prints, using `make up`. It includes every SBOM already in `seed/images/`, so delete the sample's first. It sends each package name and version to api.osv.dev: put patterns for private names in `seed/osv_skip.json` first, or set `OSV_OFFLINE=1` (what leaves the machine is listed under the repository check). `make test` and `make lint` rewrite `seed/inventory.json` for the sample, so rerun `make repo-check` before a restart; the override above writes elsewhere and is not affected.

After you change the inventory on a running stack, run `make reroute` so CVEs already seen are checked against it. Without it, a CVE is checked against the new inventory only when it next arrives.

## Operating it

One row per failure: what you see, the metric, an alert and what to do. Workers export metrics on their ops port (`worker-priority:9100/metrics`, `worker-standard:9100/metrics`), Connect on `connect:4195/metrics`; neither is published outside the compose network. Read them from inside it, as the drills do: `docker-compose exec -T connect wget -qO- http://worker-priority:9100/metrics`. No Prometheus and no alert rules ship: to alert, scrape these three targets from inside the compose network and load the expressions below as rules. Every alert fires on the first occurrence (`== 1`, `> 0`), except lane age, whose day is derived under [Capacity and limits](#capacity-and-limits), and worker down, which waits two scrapes. In `increase(…[1h])` the range only sets how long an alert stays up after the last failure; any range that spans two scrapes sees every increase.

| Failure | Symptom | Metric | Alert | Runbook |
|---|---|---|---|---|
| Model down | The board stops filling; records wait in their lane | `triage_breaker_open` (worker) | `triage_breaker_open == 1` | Check the endpoint in `LLM_BASE_URL` (the bundled one: `docker-compose logs ollama`). Records resume by themselves when it answers. `make drill-model-down` rehearses it |
| Lane backlog | Results arrive later and later | `triage_lane_oldest_record_timestamp_seconds{lane}` (worker): when the oldest record the worker fetched and has not finished was written to its lane, 0 when none is waiting | `time() - triage_lane_oldest_record_timestamp_seconds > 86400 and triage_lane_oldest_record_timestamp_seconds > 0` | `make drill-status` shows the backlog per lane. Raise `LLM_MAX_CONCURRENCY` only if the endpoint serves calls in parallel, or point `LLM_BASE_URL` at a faster endpoint ([Capacity and limits](#capacity-and-limits)). The standard lane also waits by design while the priority lane has records left: `triage_llm_yielding` on worker-standard is above 0 while it waits. A failed lag check lets the call through, logs a warning and counts in `triage_lag_check_errors_total` |
| Worker down | No results from one lane, and its lane-age alert cannot fire, because the dead worker exports nothing | `triage_lane_oldest_record_timestamp_seconds{lane}` (worker): each worker sets its lane series to 0 at start, so a missing series means a dead or unscraped worker, not an idle one | `TriageWorkerDown`: `absent(triage_lane_oldest_record_timestamp_seconds{lane="cve.priority"}) or absent(triage_lane_oldest_record_timestamp_seconds{lane="cve.standard"})` for 2m (two of Prometheus's default 1m scrapes, so one missed scrape does not page). It fires only when every replica of a lane is down, and the 2m assumes the default scrape interval | `make ps`; `docker-compose logs worker-priority` or `worker-standard` says why it stopped. A worker that exits at start names the setting to fix (see "At start", below) |
| Dead letters | A lane CVE gets no row (`make drill-status`: "lane CVEs without a row") | `triage_records_total{outcome="dlq"}` (worker); `triage_results_dead_lettered` (Connect, results sink) | `increase(triage_records_total{outcome="dlq"}[1h]) > 0`; the same for `triage_results_dead_lettered` | Read the causes: `docker-compose exec redpanda rpk topic consume triage.dlq -o :end -f '%k%h{ %k=%v}\n'`. Fix by cause (below), then `make replay-dlq`. An alert the webhook rejected is in neither counter; `make drill-status` prints the topic total as `dlq=` |
| Stuck KEV rerun | A CVE added to the KEV list keeps its old priority | none | none | `make drill-status` daily. A non-empty "KEV reruns not landed" line means a rerun result was not stored: fix the cause (dead letters above), then `make retriage-all` |
| Stale inventory | Results match the inventory from before the last `graph-load` | `triage_inventory_reload_failures_total{step}`, `triage_inventory_loaded_timestamp_seconds` (worker) | `increase(triage_inventory_reload_failures_total[1h]) > 0` | The worker log says why the reload failed. Fix the files, then re-run `graph-load` (`make up` and `make up-offline` do); the workers take it at their next batch. After each load, every worker's `triage_inventory_loaded_timestamp_seconds` must be later than the load |
| Prompt change | Results made with an older prompt stay as they were | none | none (re-triage is manual by design) | After an upgrade that bumps the prompt version, run `make retriage-all` |
| NVD outage | No new CVEs; Connect logs "NVD poll failed, the window will be retried" | `nvd_poll_failures` (Connect) | `increase(nvd_poll_failures[1h]) > 0` | Nothing is lost: the cursor stays and each poll retries the same window, then catches up poll by poll. Check that `NVD_URL` answers from the Connect container |
| EPSS outage | Records route on the other signals; review results say "EPSS was unavailable when the record was routed … check the score" | `enrich_epss_failures` (Connect) | `increase(enrich_epss_failures[1h]) > 0` | Check that `EPSS_URL` answers from the Connect container. Once it is back, `make reroute` sends the records ignored during the outage through routing again. What the outage does to records is below |
| KEV feed outage | New KEV adds are not flagged | `kev_fetch_failures` (Connect) | `increase(kev_fetch_failures[1h]) > 0` | Each run reads the whole snapshot, so the next good run heals it. Check that `KEV_URL` answers from the Connect container |

Dead-letter causes, by the `dlq-error` header:

- `decode record: …`: the lane record is not a valid NVD record. A replay sends it straight back; find who wrote it from `dlq-topic`, `dlq-partition` and `dlq-offset`, and do not replay it.
- `model call: status 5xx …` ending `so this record makes the model server fail`, or `model call: status 4xx …`: the model refuses this record, most often because the prompt is longer than its context. Raise `OLLAMA_CONTEXT_LENGTH` or lower `FETCH_MAX_CHARS` (`.env.example`), then replay.
- `… canary failed too, so the server is down` or `model unavailable: circuit breaker open`: the record was held through every outage round. Replay once the model is steady.
- `result does not match the triage schema`, or a Postgres error ending `(SQLSTATE 22…)` or `(SQLSTATE 23…)`: the results sink refused a result its table cannot hold. That is a bug: report it with the record, and replay after the fix.
- `webhook rejected the alert with HTTP …`: fix the webhook first (see `make replay-dlq` above).
- `produce for <topic>[<partition>]@<offset> to <topic>: …` naming a record too large or invalid: the broker refused the worker's output for this record itself, so a replay fails the same way. Any other produce error stops the worker instead, with nothing committed, since every record would hit it.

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

### Failure drills

`scripts/drills.sh` breaks one thing at a time on the running stack and prints what it expects next to what it saw. Each drill is `make drill-<name>`. The "observed" column is one run on 10 December 2026: the compose stack on colima, both workers pointed at Ollama on the host (`qwen3.5:4b`, the default model then) through a TCP proxy so the model could be taken away. On the bundled CPU model the same drills pass or fail the same way but wait much longer.

| Drill | Command | Expected | Observed |
|---|---|---|---|
| Happy path, full recorded sample (run before offline mode defaulted to the demo set and stopped fetching recent known-exploited CVEs) | `NVD_SAMPLE_PATH=/seed/nvd_sample.json make up-offline`, then `make drill-status` | Every CVE a lane hands to a worker ends as a row; board and API answer | 70 records in `cve.raw` (60 sample, 10 re-queued from the KEV list), 32 priority, 3 standard, 35 ignored. All 35 lane CVEs stored, eight of them after `make replay-dlq` (the two defects below had dead-lettered them); board 200, API 200 |
| Live NVD poll | `make up` | One poll writes what NVD lists for the window, then moves the cursor | Cursor `00:04:53Z` to `02:34:06Z`; `cve.raw` +91; NVD's own count for that window: 91; missing: 0 |
| Connect killed between the write and the cursor save | `make drill-connect-kill` (kills at once); the run here stopped Postgres during the page fetch so the save could not happen, then `kill -9` | Cursor unchanged after the crash; the window is polled again; no CVE missing; duplicates are fine | 2,601 records written (six pages of 500), cursor still `05:36:20Z` after the crash; restart wrote the 2,601 again and moved the cursor; 2,601 ids listed by NVD, 0 missing |
| Worker killed mid-record | `make drill-worker-kill` | The unfinished records are processed again; no dead letters; one row per CVE | Killed with 3 records unfinished; after restart results 49 to 52, rows 44 to 47, dead letters unchanged |
| Model unreachable | `make drill-model-down` | Breaker opens; records wait in the lane; dead-letter count does not move; work resumes by itself | Breaker open within 1 s; for 90 s results stayed at 14 and dead letters at 8; breaker closed 1 s after the model came back and results grew again |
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

## How it works

1. **Ingest.** Connect polls NVD for records modified since its cursor and writes them to `cve.raw`; it saves the cursor only after the write, so a crash polls the same window again. It also reads CISA's KEV list into `kev.events`.
2. **Enrich and route.** Connect looks each record up in the `inventory_keys` table, asks EPSS when the lane still depends on it, and sends the record by fixed rules to `cve.priority`, `cve.standard` or `cve.ignored` (`connect/streams/enrich_route.yaml`). No model is involved, and an ignored record costs nothing more.
3. **Triage.** One Go worker per lane runs the model steps: route (is this about something we run?), extract (affected and fixed versions, preconditions, each with a quote), check every quote against the sources, then decide a priority inside the rule bounds. Each result is `published` or sent to `review`.
4. **Store and alert.** The results sink writes each result to Postgres. It keeps a result only if it is not older than the stored one. The alerts sink posts a record to the webhook each time a CVE becomes P1.
5. **Re-triage.** When a CVE already triaged is added to KEV, `retriage` sends its stored record back to `cve.priority` (see [Operating it](#operating-it)).

The sections below give the details of each step.

### Hosted model, one call

Off by default. `TRIAGE_MODE=single` replaces the route, extract and decide calls with one call that returns the class, the facts with their quotes, a priority and a rationale. It is meant for a model large enough to hold the whole task, which in practice means a hosted one. Any OpenAI-compatible endpoint works; there is no second client.

```sh
TRIAGE_MODE=single LLM_BASE_URL=https://<endpoint>/v1 LLM_API_KEY=<key> LLM_MODEL=<model> \
  LLM_REASONING_EFFORT=omit LLM_MAX_CONCURRENCY=4 LLM_MIN_CONTEXT=0 make up-offline
```

- **No model is named here on purpose.** `LLM_MODEL` has no hosted default.
- **Request differences are switches, not code:** `LLM_MIN_CONTEXT=0` turns off the start-up context check, which asks Ollama's own API and so fails on any other server; `LLM_MAX_TOKENS_FIELD=max_completion_tokens` and `LLM_OMIT_TEMPERATURE=true` for models that refuse `max_tokens` or a temperature; `LLM_REASONING_EFFORT=omit` sends no `reasoning_effort`. The key is sent as a bearer token and is replaced by `[redacted]` in the start-up log. A worker whose first call is refused with one of these faults exits at start and names them (see "At start" under [Operating it](#operating-it)).
- **What the code checks after the call, in order** (each is recorded on the result as `guards`):
  1. `input`: every source is cut to a fixed length and wrapped in markers it cannot close.
  2. `schema`: one JSON object, a known class, a known priority, a rationale.
  3. `evidence`: every version and quote must be in the source it names, and each fixed version and range bound must be in an accepted quote of either version field (the same check multi mode uses). A version the source states as an upper bound ("X and below", "X and earlier", "up to and including X") is kept as <= X, whichever bound the model put it in; "up to X (exclusive)" is kept as < X; a lone lower bound X that the same answer lists as a fixed version is kept as < X. A quote that holds only versions and the product name is refused, since it does not say what the versions are, and the answer goes to repair.
  4. `inventory_match`: the publisher's products and the model's product against what we run. The model can add a match, never remove the publisher's. A vendor or product name in the inventory file's `aliases` table counts as the same vendor or product ("Grafana OSS" for Grafana), in the router's lookup keys as in the worker (`TestAliasKeysAgree`); any other vendor mismatch (Spring Framework filed under "Spring", Debian's redis) matches by product name only and goes to review. The publisher's version ranges for each matched asset are shown to the model next to the version we run, as untrusted data. Multi mode's decide prompt leaves them out: there they raised priorities (`docs/tradeoffs.md`).
  5. `hard_bounds`: exploited and ours is P1; not ours is P4; otherwise a P1 needs a call path from our code (`yes` under Reachability), so advisory text alone tops out at P2; whatever the model said. A CVE whose affected packages are pinned only in template code (a manifest under a directory named `template`, `templates`, `example`, `examples`, `scaffold`, `scaffolds`, `sample` or `samples`, any case) is at most P2, and exactly P2 when exploited: the product does not run it, but users who copy it do. So is one held only as a dev dependency (npm `"dev": true`, Composer `packages-dev`, Pipfile `develop`, a Poetry group other than `main`): not in the runtime, but it runs in CI and the frontend build. One pinned only under a test folder (`tests`, `test`, `fixtures`, `__tests__` or `spec`, any case) is at most P3, and exactly P3 when exploited: it runs only in the test suite. Test fixtures (`testdata`) are not in the inventory at all. A CVE takes the most urgent class among its affected packages, and the rationale names the class and the manifests. Multi mode clamps its decide step to the same bounds.
  6. `recompute_compare`: the priority is worked out again by rules from the checked facts. A model priority more than one level away goes to review at the rule priority.
  7. `confidence`: named checks on the answer (quotes found, publisher's product, router class, advisory page read; see `internal/triage/confidence.go`). Any page counts, the vendor's or not: each source records why it is the vendor's own in `vendor_evidence`, and no check reads it yet. All pass: publish. Any fails: review, with the failed checks on the result as `failed_checks`. There is no second-opinion call in this mode.
- **On a failed check:** the answer is sent back once with the reasons. If the second answer still has rejected fields but its product is backed by the sources, it is kept with those fields cleared (the `evidence` guard records `cleaned`), and the lost fields fail a check, so the result goes to review. If the second answer is not valid JSON or its product is rejected, nothing the model wrote is stored: the status is `extraction_failed` and the rules set the priority.
- **Switching mode re-triages:** each mode has its own prompt version, so a result stored by one is not skipped as unchanged by the other.

To score a hosted endpoint and price it, see [Evaluation](#evaluation).

### The repository check

"Do we run this?" is answered from what the code and the images hold, not from a hand-written list. One command runs every step:

```sh
docker pull alpine:3.14.0   # the demo image must be in the local daemon; nothing is pulled for you
make repo-check             # writes seed/images/, seed/inventory.json, seed/reach.json, seed/vulns.json (all git-ignored)
INVENTORY_PATH=/seed/inventory.json REACH_PATH=/seed/reach.json VULNS_PATH=/seed/vulns.json FIX_MANIFEST_DIR=/seed/sample-repo make up-offline
```

`scan` builds and runs on Linux and macOS only: it opens each manifest with `O_NOFOLLOW`, so it never follows a link out of the repository, and Windows has no such flag.

| Step | Command | What it proves | What it does not |
|---|---|---|---|
| Image packages | `scan image` | which OS and language packages an image holds, at which version | whether any of them runs |
| Inventory | `scan inventory` | which package versions the lockfiles pin | that the lockfile is what is deployed |
| Reachability | `scan reach` | for Go: our code has, or has no, call path to the vulnerable function | anything for other languages; calls through reflection |
| Known vulnerabilities | `scan vulns` | OSV lists this exact ecosystem, package and version under this CVE | that the vulnerable code is used; that a package with no entry is safe |
| Fix diff | in the worker | the one manifest line a non-breaking bump would change | that the bump builds or passes tests |

Two ways tie a CVE to an asset, and they are kept apart on every result:

- **By name** (always on): the CVE record's vendor and product against the inventory. Works for appliances and well-named packages; misses badly named records and false-hits on common words.
- **By exact package version** (when a report is given): govulncheck or OSV says this package at this version is affected. The asset then shows `confirmed_by` (`govulncheck` or `osv:<advisory id>`), is marked affected whatever the record calls the product, and gets the scanner's fixed version. This is the main link for image packages and Maven artifacts, whose names rarely match NVD's.

The inventory step needs nothing but the files and also runs inside compose at every start (the one-shot `inventory` service), so a bare `docker-compose up` uses the scanned repository with no manual step and no extra network. Everything else is off until its setting is given.

**What leaves the machine:** `scan vulns` sends the ecosystem, package name and version of each scanned package to `https://api.osv.dev`, and nothing else: no repository name, path or asset name. A name matched by the skip list (`-osv-skip`, below) is never sent. `OSV_OFFLINE=1` (or `-offline`) sends nothing; no report is written, so no package counts as checked. `scan reach` downloads modules from the Go module proxy and asks `vuln.go.dev`; govulncheck fetches that database's whole module index and the entries it needs by id, so it sends no module path, but the `go` command fetches every dependency through `GOPROXY`: set `GOPRIVATE` for private modules, as for any Go build. `scan image` runs with no network.

#### Where the inventory comes from

| What | Source | File |
|---|---|---|
| Packages (npm, PyPI, Go, Composer, and anything in an SBOM) | read from the repository | `seed/sample-repo/` here; your checkout with `-repo` |
| Infrastructure (appliances, platforms, servers: FortiOS, RHEL, OpenShift, Exchange...) | declared by hand, with deployment notes | `seed/infrastructure.json` |

No lockfile lists a firewall, so that half stays declared. `scan inventory -merge seed/infrastructure.json` puts both in one file (`INVENTORY_PATH`). The workers load it; the `graph-load` service writes its vendor, product and package names into the `inventory_keys` table, and Connect looks each CVE record up there with one indexed query instead of reading the file per record.

```sh
go run ./cmd/scan inventory -repo <checkout> -sbom <bom.cdx.json> -merge seed/infrastructure.json -out seed/inventory.json
INVENTORY_PATH=/seed/inventory.json make up    # the file must sit under seed/, which the containers mount
```

- **Lockfiles read:** `go.mod`, `package-lock.json` (lockfile version 2 or 3), `yarn.lock` (yarn v1), `bun.lock` (Bun's text lockfile; `workspace:`, `link:`, `file:`, git and tarball entries are skipped as not from a registry), `composer.lock`, and for Python `requirements.txt`, `poetry.lock`, `uv.lock` and `Pipfile.lock`, anywhere up to 8 directories deep. Beside a `poetry.lock` or `uv.lock`, `pyproject.toml` is read only to mark which packages the project asked for itself (`direct`); beside a `yarn.lock`, the `package.json` and its workspaces' do the same. A Poetry package whose `[package.source]` type is `directory` is this repository's code and is skipped, as uv's local sources are. `bun.lock`, `yarn.lock` and `uv.lock` mark no package dev, so the scan walks their "depends on" pairs: a package is dev when the dev dependencies lead to it and no runtime dependency does (bun: each workspace's `devDependencies` against its `dependencies`, `optionalDependencies` and `peerDependencies`, nested copies resolved the way node_modules lookup finds them; yarn: the same roots from the `package.json` beside the lockfile and its workspaces' (no `package.json`, nothing is dev); uv: the project packages' dependency groups against their dependencies and extras). A package no root reaches stays product. Where `bun.lock` and a `yarn.lock` sit in one directory, `bun.lock`'s verdict decides: bun wrote that `yarn.lock`, without peer dependencies. `.git`, `node_modules`, `vendor` and `testdata` are skipped, and so is a `go.mod` in a directory whose name starts with `.` or `_`: the go command builds none of them (`go help packages`). The `.` and `_` rule is Go's alone, so a `package-lock.json` under `.github/actions/` (code CI runs) is still read. Two lockfiles in one directory that list the same package version (bun can write a `yarn.lock` beside its `bun.lock`) give one asset: its `source` is a file whose "depends on" pairs are read when one of them lists it, else the file name sorting first, so `bun.lock` over `yarn.lock` and `poetry.lock` over `uv.lock`; the other file's pairs still reach it, as the graph looks a name up in the folder when that file no longer holds it. PyPI names are compared as PEP 503 normalises them, so `Flask` and `flask` are one asset, and a pair naming `typing-extensions` reaches the asset written `typing_extensions`. A version only one file lists is kept.
- **SBOM read:** `-sbom` takes CycloneDX JSON, the format `syft`, `trivy` and `cdxgen` write. Each component's package URL gives ecosystem, package and version; nested components are read; `file` entries are not. This is the route for ecosystems with no reader here (the sample's Maven service is listed this way). It is read as a manifest is: not through a link, not from a pipe or device, and not over 32 MiB.
- **Never:** runs anything from the repository, follows a symbolic link inside it, or reads a manifest over 32 MiB. A manifest it cannot read fails the command and nothing is written.
- **Writes:** the declared assets first, then one asset per package and version with `ecosystem`, `package`, `source`, `repo` and, where the manifest says, `direct`. Sorted, so two runs give the same bytes.
- **Naming:** a CVE record is matched on vendor and product. A Go module on a code host gives both (`github.com/qax-os/excelize/v2` → `qax-os`, `excelize`), as do a Composer name (`contao/contao`) and a scoped npm name. A bare npm or PyPI name gives only the product; the vendor is left empty and then any vendor matches. A scanned package matched on its exact name with no vendor to compare, in the inventory or in the CVE (`n/a`), is put to the model like a close name (below).
- **Rule "name-only match needs review":** a result whose match rests only on scanned packages with no vendor is never published on its own. It goes to review with the reason; it still alerts if the rules make it P1. A model `yes` with a quote that names the package lifts it, as does a scan that confirms the exact package version (govulncheck or OSV). OSV having no entry lifts nothing and clears nothing. Pending the owner's decision (alternatives in `docs/tradeoffs.md`).
- **Known misses:**
  - A package whose registry name differs from the name in the CVE record is missed (the record says `next.js`, the lockfile says `next`; Maven artifacts are named `log4j-core`, the record says "Apache Log4j"). For Go modules the reachability scan closes this gap, because it matches on module path and version.
  - Not read: `replace` directives in `go.mod`, npm lockfile version 1, yarn berry (v2 and later) `yarn.lock`, git, path and `link:` entries in `yarn.lock` (each logged at WARN), the binary `bun.lockb` (Bun 1.1 and older; `bun install --save-text-lockfile` writes a `bun.lock`), `-r` includes and URL or VCS requirements in `requirements.txt`. Container images and other ecosystems need an SBOM.
- **Sample:** `seed/sample-repo/` holds manifests chosen against the recorded CVEs, plus one small Go service with real code; its README lists what each should produce.

#### Container images

```sh
go run ./cmd/scan image -ref alpine:3.14.0 -out seed/images/alpine_3.14.0.cdx.json   # an image in the local daemon
go run ./cmd/scan image -ref ./saved.tar   -out seed/images/saved.cdx.json           # a `docker save` tarball
```

- **Tool:** [syft](https://github.com/anchore/syft) v1.57.2, run as a container pinned by digest, with `--network none` and only an image tarball mounted read-only, never the Docker socket (a socket mounted read-only still accepts every API call). An image in the local daemon is first written with `docker image save` to a temporary file under the user cache directory (inside the home directory, which colima shares with its VM), so the scan needs free disk about the size of the image. It was chosen over trivy because it only lists packages, which is all this step needs; trivy would bring its own vulnerability database and a second opinion to reconcile. Nothing is pulled or pushed: an image that is not local is an error.
- **Output:** CycloneDX JSON, read by `scan inventory -sbom`. Each package becomes an asset with `source: image:<ref>@<image id>`, so the same package in two images is two assets.
- **Naming:** an OS package has no vendor (the namespace in its package URL is the distribution). By name it can only match a CVE record that uses the same word, and then goes to review. The real link is OSV, by the CVE's id.
- **Limits:** OSV is asked about Alpine (`Alpine:v3.14`), Debian (`Debian:12`) and Ubuntu (`Ubuntu:24.04:LTS`, or `Ubuntu:25.10` for an interim release) packages, under the source package name. Ubuntu Pro (ESM) fixes are not asked for, nor is an Ubuntu release that is not in YY.MM form (logged once per release). Other distributions are listed in the inventory but not checked. `scan image` itself runs the `docker` command, which is as powerful as the daemon: run it on a machine you would run `docker` on.
- **Our own image** (`uc1-cvetriage:local`, distroless): 5 Debian packages (`base-files`, `ca-certificates`, `media-types`, `netbase`, `tzdata`) and the Go modules compiled into the binaries.

#### Known vulnerabilities (OSV)

```sh
go run ./cmd/scan vulns -inventory seed/inventory.json -out seed/vulns.json
```

One `POST /v1/querybatch` per 100 package versions, then one `GET /v1/vulns/{id}` per advisory. OSV decides whether a version is affected; nothing here compares versions to decide. Any failure fails the whole check and writes no file.

- **Skip list (`-osv-skip`, on `scan vulns` and `scan all`):** a JSON file `{"skip": ["^github\\.com/acme-internal/.+$"]}` of patterns for names that must never leave the machine, such as private module prefixes. Each pattern must compile and start with `^` and end with `$` outside any group, so it matches whole names only; Go's regexp runs in linear time. A bad file stops the command before anything is sent. Matched names are not sent and only their count is printed; they count as not checked. In `scan all` the list also holds back `go mod graph` for each `go.mod` that lists a matched module, as that command would ask the module proxy for it by name: that `go.mod` gets no `DEPENDS_ON` pairs and a note on stderr. The call-path scan (govulncheck, in `scan reach` and `scan all`) does not read the list; set `GOPRIVATE` for those modules. `make repo-check` and `make repo-graph` pass `seed/osv_skip.json`, shipped empty.

- **Fixed version:** for a language package, the lowest fixed version above ours. For a distribution package, the advisory's fixed version is copied only when it names exactly one: distribution versions (`1.1.1k-r0`, `2026b-0+deb12u1`) are not dotted numbers and are never compared here.
- **In the worker (`VULNS_PATH`):** an entry applies only to the asset with the same repository or image, manifest, package and version. A CVE arriving from NVD is looked up by its id among the entries' CVE aliases, so it reaches a worker and is tied to the asset even when the record's product name matches nothing.
- **Python reachability:** there is no call-path scanner for Python in this build. An OSV-confirmed Python or image asset shows `reachable: unknown` with the reason, and unknown changes nothing. A real answer would need a call-graph tool that understands dynamic imports, plus the vulnerable symbols per advisory, which OSV has for Go and only rarely for PyPI.

#### Names that are close but not equal

An advisory says "protobuf.js" or "Next.js"; the lockfile says `protobufjs` or `next`. Three steps settle such a pair, for the inventory match and, through it, for the fix diff.

1. **Candidates, in code** (`internal/match/candidates.go`, repeated in the router). Both names are reduced to a stem: last path segment (dropping `@scope/`, `owner/`, a Maven group), letters and digits only, minus one listed prefix (`node`, `python`, `py`, `go`, `lib`) and one listed suffix (`js`, `s`) as long as four characters remain. Equal stems make a candidate. Names under four characters and common words (`server`, `client`, `config`, `core`, `utils`, ...) make none. A package spelled exactly like the product is not a candidate: it is a name match already, and is put to the model only when there is no vendor to compare. A product name that reaches no asset and no stem ("Apache Tomcat", "Spring Framework") also makes a candidate of each package whose first word is a word of it (`tomcat-embed-core`, `spring-core`), but only when the vendor the record names with that product owns the package: the normalised vendor, with the inventory's vendor aliases applied, equals one whole segment of the package's group or owner path (the part before the last `/` or `:`, registry host dropped, split at `/` and `.`). "Apache Software Foundation" owns `org.apache.tomcat.embed:tomcat-embed-core` through the alias `apache`; "Spring" owns `org.springframework:spring-core` through a separate owner alias table used only in this comparison (`springframework` to `spring`; the inventory's alias table would also rename the product "Spring Framework"); "Docker" does not own `com.github.docker-java:docker-java`. Each new owner alias needs a real measured miss. Unscoped npm packages and PyPI packages have no owner, so they never become first-word candidates: over the week of NVD changes measured (5 to 12 December 2026), every such hit (django, flask, express, next, mongoose, pydantic) named a different package, so nothing was lost. A vendor spelled as a GitHub organisation that differs from the group is a known loss: `micronaut-projects` does not own `io.micronaut.grpc:*` (CVE-2026-81191). A vendor can still own an unrelated group: "Google" owns `com.vaadin.external.google:android-json`, so Android CVEs ask the model about it. The router's `word` keys are `owner/first word`, one per vendor spelling that owns the package, so the router and the worker apply the same rule (`TestWordKeysAgree`).
2. **Rules, in code, before any model call** (`internal/triage/link.go`, `linkNames`). A package OSV or govulncheck already tied to the CVE is not a candidate. A candidate in another ecosystem than every package a scan tied the CVE to is a `no` (`by: rule`): the advisory is about those. A candidate in the same ecosystem as a package OSV lists for the CVE is a `no` (`by: osv`): OSV was asked about it too. One package reached through two spellings of the product is asked once, under the extracted name.
3. **Decision, by the model** (`SamePackages`, prompt version `link-v5`). The names left, at most 10 per CVE (the owner's cap), go in one call: for each, is this package, in this ecosystem, the software the advisory is about? Each answer is `yes`, `no` or `unclear`, with a quote, and the quote checks apply per name. The names whose first answer was unclear are asked once more, together, in one recheck with the first answer and the reasons attached (as in the extraction repair); `name_checks` keeps both reasons. Names past the cap are dropped unasked and counted on the result (`name_checks_dropped`, also in the worker's `triaged` log line); a close name dropped this way causes no review, while an exact-name package with no vendor stays a name-only match, which goes to review as before. Ecosystem and exact package name are given as facts; the advisory text is fenced as untrusted. A settled answer is kept in memory per (product, ecosystem, package), so a pair is asked once per worker; a kept answer is reused only while it fits the text in hand (a yes when its quote passes the quote checks on this text, a no when the text does not name the package).

What each answer does:

| Answer | Effect |
|---|---|
| `yes`, with a quote that is in the sources and names the package as a package (package wording such as "package", "pip install" or "pkg:", or the name next to a version), not as a common word. For five PyPI packages whose module has another name (PyYAML `yaml`, Pillow `PIL`, opencv-python `cv2`, scikit-learn `sklearn`, beautifulsoup4 `bs4`) the module name also names the package, so "import yaml" can support PyYAML | the package is linked (`linked_by: model`). Whether its version is affected is still decided by comparison in code, and the priority bounds still apply |
| `no` from the model with a quote found in the sources, or from a rule | not linked, or taken out if a name match had put it in; recorded under `name_checks`, and the CVE stays quiet (no review). One exception: an exact name with no vendor stays linked when the CVE is on KEV, because a wrong `no` would hide a P1; the result goes to review and the first reason names the model's `no` |
| `unclear`, an unreadable answer, no answer for the name, a `yes` without such a quote, or a model `no` without a quote in the sources, twice | listed as a **possible match**; the result goes to review and is never published as a match |
| a failed call (endpoint down, timeout, error status) | no result: the worker holds the record and tries it again, as for a failed extraction |
| a first `yes` whose quote names the package only as a word, and a recheck that gives such a quote | linked, marked `linked_by: model_recheck` on the asset and `by: model_recheck` on the name check, so the links this rule made can be pulled from the stored payload (`payload @> '{"match":{"assets":[{"linked_by":"model_recheck"}]}}'`). `eval pairs` and `eval score` count them |
| a first `yes` whose quote names the package only as a word, and any other recheck answer | not linked and not dropped: the result goes to review with the reason "the package-context check rejected the model's yes; confirm it: model linked yaml (pypi) to PyYAML; check found 'yaml' only as a word; recheck said no". `eval pairs` and `eval score` count these reviews |

OSV outranks the model both ways: a package OSV confirms for the CVE is linked without a question (`linked_by: osv`), and when OSV ties the CVE to another scanned package of the same ecosystem the look-alike is not linked. Every matched asset carries `linked_by`: `exact`, `name_only`, `model`, `model_recheck`, `osv` or `govulncheck`. How well the model decides these pairs is under [Evaluation](#evaluation).

#### Is the fix a breaking change?

Every remediation with a version to move to carries a verdict, one per affected asset (`remediation.assets[]`) and one for the suggested step: `breaking: no | likely | yes | unknown`, `breaking_reasons`, `breaking_decided_by: rules | model`. **It informs the action only. It never changes a priority.**

1. **Rules, from the version numbers** (`internal/match/breaking.go`; sources: semver.org 2.0.0, the Go Modules Reference, npm's node-semver README, PEP 440):

| From, to | Verdict | Why |
|---|---|---|
| same major, 1 or above | no | the version contract promises compatibility |
| a new major | yes | where incompatible changes are released; in Go also a new module path (`/vN`), so every import changes. Release notes can lower it to `likely`, never to `no` |
| 0.x to another 0.x minor | likely | below 1.0 nothing is promised |
| 0.x patch | no | nothing is promised, but package managers treat it as compatible |
| pre-releases, Go pseudo-versions, `+incompatible`, PEP 440 epochs, calendar versions | unknown | no rule applies |
| image (distribution) packages, declared appliances | unknown | their versions follow other rules |

2. **The model, only with text to read** (`internal/triage/breaking.go`, prompt version `breaking-v2`, on by default; `RELEASE_NOTES_FETCH=false` turns it off). The worker fetches the fixed version's release page from the package's GitHub repository, through the same guarded fetcher as advisories, and asks one question: breaking yes, no or unclear, with quotes and what a user must change. The repository is the one the OSV advisory names, or the module path for a Go module on GitHub. Limits on the model:
   - every answer needs at least one quote found in the fetched notes, or it counts as unclear and the rules' verdict stands;
   - it settles `likely` and `unknown` either way;
   - it can raise a rules `no` to `likely`, never straight to `yes`;
   - it can lower a rules `yes` (a major bump) to `likely` when the notes say nothing breaks, never to `no`: a major bump never gets a pull request on the model's word;
   - nothing fetched: the verdict stays as the rules left it and the reason says so. A tag with no GitHub release counts as nothing fetched: its page holds only the tag's commit message;
   Answers are kept in memory per (ecosystem, package, from, to). Unlike the name checks (at most 10 per CVE), these steps have no cap: one per affected asset, each up to two page fetches and one model call, minus the steps already answered (owner's decision).

3. **What the verdict does:**

| Verdict | Action | Diff | Pull request (if switched on) |
|---|---|---|---|
| no | `bump` | yes | yes |
| likely, unknown | `bump` | yes, labelled | no |
| yes | `upgrade_needs_code_changes`, with the reasons | no | no |

The fixed version suggested is the lowest fix above the version in use, which is the lowest one in the current major whenever such a fix exists; each asset gets the fix OSV names for its own version.

When the advisory names no fix that orders against the version in use (the action would be `mitigate`), the publisher's ranges may still name one (`FixFromRanges`, `internal/match/remediation.go`): the exclusive upper bound of the range that holds the version, provided no affected range holds that bound. The nearest bound above is not used: nginx 1.26.2 sits in 1.13.10 to before 1.31.2, and the nearer 1.30.3 is still affected. The result is `upgrade` to that version or later on the asset's branch, never `bump`, so it never becomes a pull request: a publisher bound need not be a release (Spring lists 7.0.7.1). `extraction.fixed_versions` is left as the text gave it. There is no target, and the action stays `mitigate`, when the holding range has only an inclusive upper bound, a version does not compare (build numbers, distribution NEVRA, "0unspecified", pre-releases with the same numbers), any range runs backwards (a build-number scheme), or the publisher does not list the asset's branch. A publisher `>= X` with no upper bound marks where a branch starts (Atlassian lists one per release) when another range ends above X, so it is then ignored when checking the target. The same rule decides whether the asset is affected at all; the publisher's ranges and the advisory's are judged together (`match.Affected`, `docs/tradeoffs.md`), and an "X and later" that release notes do not close goes to review.

**What leaves the machine:** unless `RELEASE_NOTES_FETCH=false`, requests to `github.com/<owner>/<repo>/releases/tag/<version>`, which tell GitHub which package version is being looked at, and to `github.com/<owner>/<repo>/releases` for a CVE whose range has no upper bound (below). Nothing else is sent.

**What the verdict cannot know:** behaviour that changes with no API change; breakage in the fixed version's own dependencies; anything the release notes leave out; releases between the two versions (only the fixed version's page is read); packages whose notes are not GitHub releases. No code is compared: `scan` does not yet diff the exported API of the two versions (Go's `apidiff` could; see `docs/tradeoffs.md`). Runtime floors (npm `engines`, `requires-python`, the `go` directive) are not checked, because the lockfile records them for the installed version only.

`RELEASE_NOTES_LIVE=1 go test ./internal/triage -run Live` runs the fetch path against github.com, unauthenticated, on five rows (at most 10 page requests). Measured on 12 December 2026: the release pages of jinja2 3.1.3, logrus 1.9.3 and flask 3.0.0 were read with their notes intact; a missing tag (jinja 9.9.9) gave two 404s and the rules' verdict; lodash 4.17.21, a tag with no release, came back as a 200 page and was given to the model until the tag-page check above was added. These are web pages, not the REST API: its 60-an-hour quota stayed at 60. No rate limit was hit; a 429 is handled like a 404, with no retry.

#### Reachability

The inventory says "we pin this package". For Go code, `scan reach` says whether our code calls the vulnerable function.

```sh
go run ./cmd/scan reach -repo <checkout> -out seed/reach.json
```

It runs the pinned `govulncheck` (v1.11.0) with `-format json` in every Go module of the repository the inventory lists (not those under `testdata` or a `.` or `_` directory) and writes one finding per CVE and module:

| Reachable | When |
|---|---|
| `yes` | govulncheck found a call path from the repository's code to a vulnerable function; the functions are listed. |
| `no` | the module is required, or its package imported, at a vulnerable version, and no call path was found. |
| `unknown` | the scan could not look for call paths (not a source scan at symbol level). |

A CVE the scan says nothing about has no finding. A module that does not build is named, listed under `skipped` and has no findings. Neither is ever read as "no". If no module at all could be scanned, the command fails and writes no report.

How the worker uses a finding (`REACH_PATH`):

- **It belongs to one asset.** A finding names a repository, a `go.mod` and a module at a version; it applies only to the inventory asset scanned from that same manifest. A declared asset, or the same module in a repository that was not scanned, is untouched.
- **It can add a match.** govulncheck matches on module path and version, so a CVE it reports is in our code even when the CVE record uses a name the inventory does not (`golang.org/x/text` is "n/a" in its NVD record). The router sends such a CVE to a worker, the asset is listed as affected, and the fix version comes from the scanner.
- **"Not reachable" goes to review; it never lowers the priority.** When every asset that may be affected was scanned and none calls the vulnerable code, the result keeps its priority and goes to review. The review reason names the scanned repositories, says "from a stale scan" when a holder's last scan failed, and says why the priority stands: the scan may be incomplete or out of date, and a remediation deadline may still apply, so a person confirms reachability and sets the timeline. No second extraction is run for it. A known-exploited CVE stays P1 and is published as before. `yes` is what lets a CVE that is not known exploited reach P1 (`hard_bounds`); `unknown` changes nothing.
- The verdict is part of the input hash, so a changed scan result is triaged again the next time the CVE arrives.

Limits:

- Go only. CVEs in other ecosystems get no finding.
- The scan needs the Go toolchain and network access (the module proxy, and https://vuln.go.dev), so it runs on the host or in CI, not inside compose.
- Run it on trusted repositories only: the Go toolchain loads and type-checks the code, and cgo packages invoke the C compiler. It does not run tests, binaries or `go:generate`.
- Static analysis misses calls made through reflection, and code that was not scanned.
- `scan reach` writes one report for one repository; `scan all` (next section) merges the reports of several.

### Proposed fixes (optional, off by default)

When a result's remediation is a non-breaking bump (same major version), the worker can show the one-line change it would make to a dependency file. It is a dry run: nothing is sent anywhere and the checkout is only read.

Switch it on by naming a checked-out repository the workers can read. `seed/` is already mounted, so for the sample repository `FIX_MANIFEST_DIR=/seed/sample-repo` is enough. For your own checkout, mount it read-only:

```yaml
# docker-compose.override.yml
services:
  worker-priority: &fix
    volumes: ["/path/to/your/checkout:/repo:ro"]
    environment: { FIX_MANIFEST_DIR: /repo }
  worker-standard: *fix
```

For an asset that came from the repository scan, the worker reads the manifest beside the lockfile the asset was found in (`web/package-lock.json` → `web/package.json`) and looks for the exact package name the scan recorded. Otherwise it looks at `go.mod`, `package.json` and `requirements.txt` at the top of that directory. The diff is stored on the result (field `fix`), shown on the CVE's page, and written to `fix.proposals`.

A proposal is made only when all of these hold:

- the fix keeps the major version, and is above the version in use;
- the package is declared exactly once, and its line holds the affected version;
- the line is a pin, or a `^`/`~` range that does not already allow the fix. `^1.2.3` already allows any later 1.x and `~1.2.3` any later 1.2.x; then the installed version comes from the lockfile, which this does not touch.

Lockfiles are out of scope, `go.sum` included (run `go mod tidy` after applying a `go.mod` diff); Renovate or Dependabot do that properly. A CVE triaged before the setting was switched on gets its diff the next time it is triaged, not at once: an unchanged record is skipped. For an asset that was not scanned, the package is looked up under the advisory's product name, `vendor/product` and `github.com/vendor/product`, so a package whose registry name differs from the advisory's (`protobuf.js` and `protobufjs`) gets a proposal only when the inventory was built by the scan.

**Real pull requests** need two more settings, and both must be set: `FIX_REPO` and `GITHUB_TOKEN`. `FIX_REPO=owner/name` names one repository; with a graph, `FIX_REPO=payments=acme/payments,search=acme/search` maps scanned repository names to GitHub repositories, each listed once, and each one listed gets its own pull request for its own manifest (a scanned repository not listed gets the diff only). Use a fine-grained token limited to those repositories with "Contents: read and write" and "Pull requests: read and write". The worker then opens one pull request per CVE on branch `cve-fix/<cve_id>`, and only for a published result: one sent to review, or whose extraction failed, keeps its diff for a person. If a pull request was ever opened from that branch (open, merged, or closed by a person, even with the branch deleted) it opens nothing and links the newest one instead, so a re-triage or a replay cannot open a second one and still carries the link. The change is recomputed from the default branch, not copied from the local checkout. A failed pull request is logged and its reason shown on the CVE page, and the triage result is otherwise unaffected; a failure after the branch was created deletes that branch, so the next run tries again. This path is tested against a stand-in server only; it has never been run against GitHub.

Compose passes both settings to the workers, so a `GITHUB_TOKEN` exported in your shell now reaches the worker containers; without `FIX_REPO` it is never used, and the worker never logs it.

### Several repositories: the dependency graph

`scan all` scans every repository in a config file and joins the results into one graph: which repository pins which package, which package needs which, which image holds which, and which CVE affects which exact version.

```sh
make repo-graph    # scans the three fixture repositories in seed/repos.json into seed/graph/ (git-ignored)
INVENTORY_PATH=/seed/graph/inventory.json REACH_PATH=/seed/graph/reach.json VULNS_PATH=/seed/graph/vulns.json \
  GRAPH_PATH=/seed/graph/scan.json FIX_MANIFEST_DIR=/seed/repos make up-offline
```

The config is JSON (`seed/repos.json`), one entry per source:

```json
{"sources": [
  {"name": "payments", "path": "repos/payments", "owner": "team-payments", "service": "checkout", "images": ["alpine:3.14.0"]},
  {"name": "web", "git": "git@github.com:example/web.git", "ref": "main", "reach": false}
]}
```

| Field | Meaning |
|---|---|
| `name` | Required, unique, lower case. The repository's name everywhere else. |
| `path` or `git` | Exactly one. A directory (relative to the config file), or an `https`/`ssh` URL with an optional `ref` (branch or tag). |
| `owner`, `service` | Optional. Shown with every CVE that reaches the repository. |
| `images`, `sboms` | Optional. Image references in the local Docker daemon (scanned with syft), or CycloneDX files already written. |
| `reach` | Run the call-path scan. Default: `true` for `path`, `false` for `git`. |

What a run does, per source and at most `-jobs` (default 4) at once: inventory from the lockfiles, images, OSV lookup, call-path scan. It writes `scan.json` (one snapshot per source) and derives `inventory.json`, `reach.json` and `vulns.json` from the same graph, so the worker's inputs cannot disagree with it.

- **One source failing does not blank the others.** A source that cannot be cloned or scanned keeps its previous snapshot, marked `stale` with the error; the page shows the mark. A source that never scanned is listed, empty and stale. A failed call-path scan alone is not stale: the snapshot says `reach_scanned: false` and why.
- **Rescanning some sources.** `-only payments,search` scans the named sources (each must be in the config); every other source keeps its snapshot from the last run's `scan.json`, not marked stale, with only `owner` and `service` taken from the config (as for a source that failed). One left out that has no snapshot yet is listed, empty and stale. `scan.json` and the worker files therefore always cover the whole config.
- **The config is the list.** A source taken out of the config is not carried forward, and the next `scan load` deletes its rows.
- **Same input, same output.** Sources, assets, nodes and edges are sorted; only `scanned_at` differs between two runs over unchanged repositories.
- **Cloning.** Clones are kept in `-cache` between runs. A kept clone is updated with `git fetch --depth 1 --no-tags --no-recurse-submodules <url> <ref>`, `checkout --force --detach FETCH_HEAD` and `clean -ffdx`, so nothing changed or left in it survives; if any step fails it is deleted and cloned again. The clone is `git clone --depth 1 --single-branch --no-tags --no-recurse-submodules --template=`; every git call runs with `core.hooksPath=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=https:ssh` and `GIT_LFS_SKIP_SMUDGE=1`. Credentials are the ones git already has (credential helper, ssh agent). A URL that carries a user or token is refused and never printed. No hook, template or submodule of the repository is used, and nothing in the clone is executed. Objects of earlier commits stay in the cache; delete `<cache>/<name>` when it grows too large.
- **Go dependency pairs.** `go.mod` does not say which module needs which, so each `go.mod` and its `go.sum`, copied alone to a temporary directory, are given to `go mod graph`. No code of the repository runs: there is no source file in that directory, and the command only reads module requirements. It runs with the same go environment as the call-path scan below, plus `GOFLAGS=-mod=mod`, within the run's `-timeout`. It needs the module proxy, or the modules already in the local cache. A `go.mod` whose graph cannot be had gets no pairs and a note on stderr; the source is not marked stale. `-offline` (or `OSV_OFFLINE=1`) skips this step as well as OSV and prints one line saying so; Go modules then get no `DEPENDS_ON` pairs.
- **The call-path scan on code you have not read.** govulncheck makes the go command load and type-check the code; that is why `reach` is off by default for a `git` source. When you turn it on for one, the scan runs with `GOFLAGS=-mod=readonly`, `GOTOOLCHAIN=local` (a `toolchain` line cannot fetch another Go), `CGO_ENABLED=0` (no C compiler is started; calls made only from cgo files are not seen), `GOWORK=off`, `GOVCS=*:off` (no git for a module the proxy lacks), `GOAUTH=off`, `NETRC=/dev/null` and `GIT_TERMINAL_PROMPT=0` (no credentials), and your `GOPROXY` without `direct` (`https://proxy.golang.org` if nothing is left), so a module the proxies lack fails instead of go asking the host its path names, which a `go.mod` could aim anywhere. Such a module is then reported as not resolved. It still needs the network: the module proxy for the dependencies and vuln.go.dev. For code you do not trust at all, run `scan all` in a throwaway container.

#### The graph

Two Postgres tables, `nodes` and `edges` (migrations `0002_graph.sql` and `0004_graph_sources.sql`), loaded by the `graph-load` service at start. Every edge carries the source it came from; a load replaces, in one transaction per source, the rows of the sources in `scan.json`, then deletes the rows of every source `scan.json` does not list (it lists the whole config, see `-only`) and every node no edge uses any more. Each load bumps a counter (`load_version`), which the workers watch.

| Node | Key |
|---|---|
| repository, service, manifest, image | `repo:<name>`, `service:<name>`, `manifest:<repo>/<path>`, `image:<ref>@<id>` |
| package version | `pkg:<ecosystem>/<name>@<version>` |
| vulnerability, function | `vuln:<CVE id>`, `symbol:<module>#<function>` |

| Edge | From, to | Established by (`by`) |
|---|---|---|
| `CONTAINS` | repository, manifest | the scan |
| `DECLARES` | manifest, package version (with `direct`) | the manifest's file name |
| `DEPENDS_ON` | package version, package version | the lockfile (`package-lock.json`, `bun.lock`, `yarn.lock`, `poetry.lock`, `uv.lock`), or `go mod graph` for `go.mod` |
| `INCLUDES` | image, package version | syft |
| `AFFECTS` | vulnerability, package version (with the fixed version) | `osv:<advisory id>` or `govulncheck` |
| `CALLS` | repository, function | govulncheck |
| `RUNS`, `BUILT_FROM` | service to image, service to repository | the config |

Every edge carries `by` and `scanned_at`. Three questions are answered by walking edges with recursive queries (`internal/graph/store.go`), also from the command line:

```sh
export GRAPH_DSN=postgres://worker_ro:...@localhost:5432/triage
go run ./cmd/scan query -cve CVE-2021-38561                    # blast radius: every repository, service and image, each with the path
go run ./cmd/scan query -repo reports                          # the open CVEs of one repository
go run ./cmd/scan query -package pkg:pypi/markupsafe@2.1.3     # what depends on a package, through any number of hops
```

What changes in a result when a graph is loaded:

- `match.blast_radius` lists every holder with its version, its own reachability verdict, the fixed version, owner, services and the path; the detail page shows the list.
- `remediation.assets` carries a diff per repository (with `FIX_MANIFEST_DIR` pointing at the directory that holds one checkout per repository name).
- Reachability uses the worst case: one repository that calls the vulnerable code (or could not be told) keeps the result out of the "not reachable" review, whatever the others say. The rationale names every holder.
- The affected set is part of the input hash: a repository that starts or stops holding the package, a service that starts running it, or a scan going stale triggers a re-triage the next time the CVE arrives (or at once with `make reroute`).

Without `GRAPH_PATH` no graph is loaded (rows of an earlier load are kept; on a fresh database the graph is empty and results look as before); the single-repository commands (`scan inventory`, `reach`, `image`, `vulns`) are unchanged.

Limits:

- A repository is affected when its own manifest or image pins an affected version. `DEPENDS_ON` explains why a package is there; it is read for `package-lock.json`, `bun.lock`, `yarn.lock`, poetry, uv and Go modules only. `composer.lock` records it (each package lists its `require`) but has no reader for it yet; `requirements.txt` and `Pipfile.lock` do not say which package needs which.
- A load deletes the rows of every source its `scan.json` does not list. Load a `scan.json` written by `scan all` from the current config, never one cut down by hand: a source missing from it loses its rows.
- The workers read the three files at start and again after each graph load. A reload that fails keeps the files read before, logs why and counts in `triage_inventory_reload_failures_total{step="build"}`; it is not retried until the next load. A load count that cannot be read logs a warning and counts under `step="check"`. `triage_inventory_loaded_timestamp_seconds` keeps the time of the files still served: a worker whose time is older than the last `graph-load` still serves the files from before it. The workers check the load counter once per poll batch, before the batch's records, one indexed single-row read, so there is no interval to tune: a load takes effect at the next batch, and every record of one batch runs against the same files. The in-memory answers to "same package?", "breaking change?" and the release-notes fix are kept across a reload and reused, since none depends on the graph. Each answer cache holds at most 1,024 entries; past that an arbitrary entry is dropped and its question is asked again. An answer is at most one model reply (`LLM_MAX_TOKENS`, 1,024 tokens at about 4 bytes each, so 4 KiB), so the three caches hold about 12 MiB when full, under 5% of a worker's 256 MiB memory limit. After a new `make repo-graph`, re-run `graph-load` with the same paths (`make up-offline` does); the workers need no restart.

### Schema migrations

The schema is versioned with [goose](https://github.com/pressly/goose) (used as a Go library, so the version is pinned in `go.mod` and no extra image is pulled). The files are in `db/migrations`, are compiled into the image, and are applied by the one-shot `migrate` service on every start. Starting with nothing pending is a no-op.

- **To change the schema:** add the next numbered file, for example `db/migrations/0002_add_index.sql`, with a `-- +goose Up` and a `-- +goose Down` part. Never edit a file that has been applied. Then `make up` (or `docker-compose build migrate && make migrate` on a running stack). `make migrate-status` shows what is applied.
- **Roll back one step:** `docker-compose run --rm migrate down`. Rolling back the first migration drops every table and its data; that is what "down" means for the file that creates them.
- **Who may change the schema:** only the `migrator` role, which owns it and is neither a superuser nor able to create roles. `connect_rw` can read and write rows; `worker_ro` and `api_ro` can only read. None of the three can create, alter or drop anything.
- **Where roles and grants live:** roles and passwords are cluster-wide and secret, so `db/roles.sh` creates them from the environment on every start, as the superuser. Grants name tables, so they are in the migrations and change with the tables.
- **A data volume from before migrations existed** is adopted on the next start: `db-roles` hands the existing tables to `migrator`, and the first migration, whose statements are all "if not exists", records version 1 and leaves the rows alone.
- **Limit:** a migration runs while the old services are stopped, because compose starts them after it. Under an orchestrator that rolls services one at a time, each migration must also work with the previous version of the code.

### Services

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
| `connect` | Six pipelines in streams mode: NVD and KEV ingest, enrich and route, re-triage, results sink, alerts sink | NVD, KEV, EPSS, topics | topics, Postgres, webhook |
| `worker-priority`, `worker-standard` | The model workflow, one process per lane | `cve.priority` / `cve.standard` | `triage.results`, `triage.alerts`, `triage.dlq` |
| `api` | Board and JSON API, read-only | Postgres | |
| `webhook` | Stand-in alert receiver | | its log |

### Topics

| Topic | Partitions | Kept | Holds |
|---|---|---|---|
| `cve.raw` | 12 | compacted | Latest NVD record per CVE. Stamped by the broker (LogAppendTime); that time is the version the results sink guards on |
| `cve.priority`, `cve.standard` | 3 | forever (no time or size limit) | Work for the model. Three, because the model is the limit, not the broker. Never expired: a backlog that outgrew a fixed window would lose untriaged CVEs with no error |
| `cve.ignored` | 12 | 30 days | Records the rules skipped, for audit, each with `ignored_reason`: `rejected`, `no_description`, `old`, `vendor_only_no_signal`, `no_product_data_no_signal`, `not_in_inventory`, or `epss_unavailable` when the EPSS lookup failed (see [Operating it](#operating-it)). A record enrichment could not process carries the error in its `enrich-error` header and, when it is JSON, `ignored_reason: processing_error` (counted in `enrich_record_errors` on Connect's `/metrics`) |
| `kev.events` | 12 | compacted | CISA known-exploited entries |
| `triage.results` | 12 | compacted | Latest result per CVE |
| `triage.alerts` | 12 | 14 days | A record each time a CVE becomes P1 |
| `triage.dlq` | 12 | 14 days | Records that failed, with the reason in headers. Results the sink refuses are also counted as `triage_results_dead_lettered` on Connect's `/metrics` |
| `fix.proposals` | 3 | 14 days | Proposed version bumps; written only when `FIX_MANIFEST_DIR` is set |

## Evaluation

The labelled rows, how each label was decided and checked against vendor sources, and the dev/test split are in [`eval/README.md`](eval/README.md). The labels are a draft until their status says reviewed.

Commands (run `make inventory` first; the labels name assets the scan produces):

```sh
go run ./cmd/eval score -mode multi -model <model>                     # the whole triage on the labelled rows
go run ./cmd/eval score -mode single -model <model> -base-url https://<endpoint>/v1 -price-in <in> -price-out <out>
go run ./cmd/eval pairs -model <model>                                 # the "same package?" decider, eval/name_pairs.json
go run ./cmd/eval breaking [-model <model>]                            # the breaking-change verdict, eval/breaking_rows.json
```

Cost per CVE = (tokens in x price in + tokens out x price out) / 1,000,000, from the tokens the endpoint reports; prices are yours to supply, per million tokens. Not run against a hosted endpoint here: no key was available.

What has been measured, each on the labels and prompts of its day, so the runs are not comparable with each other:

- **Multi mode** on the labels and split of commit `961f186` (12 December 2026, `qwen3.5:4b`, reasoning off, prompts v5.1 + `link-v3` + `breaking-v2`, the 44 dev rows of the redrawn split): 4.9 calls and 20.7 s per CVE; 29 published and 15 sent to review; acceptable priority on 90% of all rows and 93% of the published ones (27 of 29), exact priority 54%, affected assets right 84%. These are draft labels, so this is a first reading, not a before and after. The labels and the prompts have changed since, so a re-run today gives different numbers.
- **Single against multi**, with the local 4B model on the draft labels (43 dev rows, prompts v4; not re-run after the v5 wording change): single mode took 9.0 s and 1.4 calls per CVE against 12.0 s and 4.1 calls for multi, with the same extraction accuracy and a weaker priority (46% exact against 58%). Measured against an older inventory, older labels and the split of 10 December 2026. The tables are in `docs/tradeoffs.md`.
- **The default model's text-only build** (`make model-text`, on the Mac, 13 December 2026, 44 dev rows): priority acceptable on 41 of 44 and exact on 31, as the published tag scored, at 24.4 s per CVE against 14.2 s, because without the draft model there is no speculative decoding.
- **Same package?** `eval/name_pairs.json` has 13 pairs: 9 drafts written before any run and not reviewed, then a PyYAML row quoting the real CVE-2020-14343 advisory, added for the clean-recheck path, then three Maven rows for the first-word candidates, written before any model run on them, with no score recorded here yet: Apache Tomcat against `tomcat-embed-core` from the CVE-2026-101296 description, expected `unclear`, and two made-up Spring rows against `spring-core`, Spring Framework expected `yes` and Spring Security `unclear`. The bundled model got 8 of the 9 drafts with one wrong `yes` ("Requests" and `python-requests`); that is why a `yes` must quote text naming the package. With that guard: 9 of 9, no wrong `yes`. Nine pairs show the step is sane, not how good it is. The last run (13 December 2026, `qwen3.5:4b`, the 10 rows before the Maven ones): 10 of 10, no wrong `yes`, 1 review from a rejected first `yes` (PyYAML against `yaml`), 0 linked on recheck, at 12 calls, 4173 tokens in and 14.3 model seconds. The live model answered the PyYAML row `yes` on the first call with a quote that passed, so it did not take the recheck path; only a fake-model test drives that path. The eval asks one name per call, so it cannot show the saving on a CVE with many close names (`docs/tradeoffs.md`, close names). Earlier prompt versions and their scores are in `docs/tradeoffs.md`.
- **Breaking change?** `eval/breaking_rows.json` holds 12 draft bumps of real packages with their recorded release notes. One label changed on 13 December 2026, after model runs had been seen: requests 2.31.0 to 2.32.0, whose notes drop CPython 3.7, went from `no` to `yes`, then to `likely`. `likely` is how the other two same-major bumps that raise a runtime floor are labelled: `golang.org/x/text` 0.4.0 (its `go` directive goes from 1.11 to 1.17) and pyyaml 5.4 (drops Python 3.5). Re-scored from the five saved runs of 12 and 13 December, with no new model call (right of 12, then wrong `no`, under `no` → `yes` → `likely`):

| Run | Answer on the row | Right | Wrong `no` |
|---|---|---|---|
| `gemma4:e4b` | `no` | 10 → 9 → 9 | 1 → 2 → 2 |
| `qwen3.5:9b` | `no` | 10 → 9 → 9 | 1 → 2 → 2 |
| `qwen3.5:4b` | `likely` | 10 → 10 → 11 | 1 → 1 → 1 |
| `gemma4:12b` | `likely` | 10 → 10 → 11 | 1 → 1 → 1 |
| `nuextract3` | `likely` | 9 → 9 → 10 | 1 → 1 → 1 |

The failure drills under [Operating it](#operating-it) test the pipeline's behaviour, not the model's answers.

## Capacity and limits

Every figure below starts from the two measured runs under Speed, in [Run it](#run-it): 141 and 283 s per CVE, wall clock, on the bundled CPU server at `LLM_MAX_CONCURRENCY=1`, both workers sharing the one server. Five CVEs a run is a small sample.

- **One model slot** serves 86,400 / 283 = 305 to 86,400 / 141 = 612 CVEs a day. The model runs once per routed CVE, not per repository. Multi mode made 4.9 calls per CVE in the 12 December dev run (see [Evaluation](#evaluation)); a faster endpoint moves the per-CVE time, not the shape of this sum.
- **Arrivals.** Routed CVEs a day = ρ(R) x NVD records modified a day + KEV adds. ρ(R) is the share of NVD records that match the inventory of R repositories and so reach a lane (`enrich_route.yaml`); the rest are ignored by rule at no model cost. Counted on 12 December 2026: about 1,382 NVD records modified a day; KEV adds averaged 1.3 a day over the last 90 days. So one slot keeps up while ρ(R) stays under 305 / 1,382 = 22% (slow end) to 612 / 1,382 = 44% (fast end). ρ(R) is not measured here.
- **Repositories** matter only through ρ: a repository that adds no new package names adds no model work.
- **Past capacity** the lanes queue in Redpanda and nothing is lost: the lanes are never expired. Raise `LLM_MAX_CONCURRENCY` only when the endpoint serves calls in parallel.
- **When the lane-age alert fires.** Capacity is counted per day, so a record that has waited more than a day means the lane did not clear a day's arrivals in a day. When arrivals run a share s over capacity, the backlog grows by s × capacity a day, so the wait on day d is s × d days and the alert fires on day 1/s (day 2 at 50% over, day 10 at 10% over). A vendor's monthly batch of hundreds of CVEs can also trip it for a day or two and clear on its own.
- **KEV adds.** A KEV add for a CVE triaged before costs no NVD call: the stored record is sent back, and a rerun that never lands stops after one round of 5 sends (see [Operating it](#operating-it)). A KEV add with no stored record is fetched from NVD on a backoff (1, 2, 4, 8, 12 hours, then 1 hour again) for `KEV_RECENT_DAYS` (14) days, which can run into a 15th as KEV dates are days: at most 64 calls for each such CVE in 14 days, 69 in 15, against 336 to 360 at one call an hour.
- **The next 10x.** Take 3,050 routed CVEs a day: ten times what one slot serves at the slow end (305), since ρ(R) is not measured. That needs 3,050 × 283 / 86,400 = 10 slots at the slow end and 3,050 × 141 / 86,400 = 5 at the fast end. The model breaks first. The next limits, in order:
  1. **Partitions.** Each lane has 3 partitions, and a worker keeps one record in flight per partition (`internal/kafka/consumer.go`, `processPartition`). The standard lane holds each model call while the priority lane has records left (`YIELD_TO_GROUP_ID` on `worker-standard`), so the two lanes keep about 3 model calls going, not 6. 3 slots serve 3 × 86,400 / 283 = 916 CVEs a day at the slow end (30% of 3,050) and 3 × 86,400 / 141 = 1,838 at the fast end (60%). So the partitions cap the work before even the 5 slots of the fast end are used.
  2. **One worker per lane** (`docs/tradeoffs.md`, "One worker per lane") keeps a lane at those 3.
  3. **The caches.** The "same package?", release-notes and "breaking change?" caches are capped at 1,024 entries each (about 12 MiB in all) but live in one process, so a second replica repeats their model calls.

  What I'd change: more partitions on the lanes, at least one per slot, with `LLM_MAX_CONCURRENCY` raised to match an endpoint that serves calls in parallel; partition-revocation handling before any extra replica, as that tradeoffs entry says; then the caches moved to Postgres.

### Not covered

- The board and API have no login. Only the API is published, on 127.0.0.1.
- The database passwords in `.env.example` are dev defaults: set the five `*_PASSWORD` values in `.env` before using a shared host.
- Reachability covers Go only ([Reachability](#reachability)).
- Lockfiles and names the scan misses are listed under "Known misses" in [Where the inventory comes from](#where-the-inventory-comes-from).
- Real pull requests have been tested against a stand-in server only, never against GitHub.
- The evaluation labels are a draft until their status says reviewed.

## Developer workflow

Needs Go on the host (the version in `go.mod`) and Docker for the Connect tests. `make test` and `make lint` build `seed/inventory.json` first, which Connect reads.

| Command | What it does |
|---|---|
| `make test` | `make test-go`, then `make test-connect` |
| `make test-go` | `go test -race -count=1 ./...`. Set `TEST_DSN` to a Postgres superuser DSN to include the store and sink SQL tests; they work in their own schema (`cvetriage_test`) and leave other tables alone |
| `make test-connect` | The Connect unit tests under `connect/tests/`, in the pinned Connect image |
| `make lint` | gofmt, `go vet`, golangci-lint v2.16.0 with its default linters and Connect lint of every pipeline and tool. `.golangci.yml` has no exclusions and no baseline, so every finding fails. The module has 0 findings today. Run `make tools` once if it is missing |
| `make tools` | Builds the pinned golangci-lint (v2.16.0) into ./bin with go install, downloading it through the Go module proxy. make lint and the pre-commit hook use ./bin first, else golangci-lint on PATH |
| `make hooks` | Opt-in pre-commit hook: gofmt and golangci-lint on the staged Go packages; links .git/hooks/pre-commit and leaves core.hooksPath alone, so the secrets hook still runs |

CI (`.github/workflows/ci.yml`) runs `make lint`, `make test` (with the SQL tests against a Postgres 16 service container) and `govulncheck ./...` on every push and pull request. It installs the same golangci-lint, checked against its release checksum. It does not run the model or the evaluation.

### End-to-end tests (`make e2e`)

_(placeholder; filled in when the `make e2e` target lands)_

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
| `connect/streams/` | One file per pipeline: two ingest pipelines, enrich-and-route, re-triage and two sinks. Run together in streams mode. |
| `connect/offline/` | Replacement ingest pipeline that replays the recorded NVD sample when NVD is unreachable. |
| `connect/tools/` | One-shot Connect configs that are not streams: `replay_dlq.yaml`, behind `make replay-dlq`; `resend.yaml`, behind `make reroute` and `make retriage-all`. |
| `connect/tests/` | Unit tests for the Bloblang mappings. |
| `scripts/` | `drills.sh`, the failure drills; `lib.sh`, its helpers; `fixtures/`, two made-up CVE records the drills send; `preflight.sh`, the memory check before `make up`. |
| `db/` | `migrations/`: the versioned Postgres schema (tables, history trigger, grants), applied by goose on every start. `roles.sh`: the four database roles and their passwords. |
| `eval/` | The labelled evaluation set (`labels.json`, a draft until its status says reviewed) and a second set (`labels.fable.json`), model-made on the 65 scored rows labelled before 13 December 2026 and carrying the same hand labels as `labels.json` on the 88 added that day; `labels.json` takes its primaries on 12 rows and keeps the vendor-checked ones on the rows settled from vendor advisories (see [`eval/README.md`](eval/README.md)). Scored with `go run ./cmd/eval score`. |
| `seed/` | Data shipped with the repo: the software inventory, a recorded NVD sample for offline runs, the demo fixtures and `sample-repo/`, manifests for `scan inventory`. |
| `.githooks/` | `pre-commit`, linked by `make hooks`. |
| `.github/workflows/` | CI (`ci.yml`); see [Developer workflow](#developer-workflow). |
