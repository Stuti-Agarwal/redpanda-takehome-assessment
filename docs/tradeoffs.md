# Tradeoffs: raw material

Notes for the write-up, not the write-up. Facts only. "Measured" means it was run; everything else is reasoning. Every dev or test score below was measured against an older generated inventory and older labels (before the billing-service rows named the scanned packages and before the vendor-checked primaries were restored, 12 December 2026), and on the dev/test split drawn on 10 December 2026 (43 dev, 22 test; redrawn on 12 December 2026 to 44 dev, 21 test, nine rows out of test and eight in), so it is not comparable with a run on the current ones.

## 1. Who writes the sink: Connect or the service

- **Chosen:** Connect. The worker only produces to `triage.results` (compacted, keyed by CVE). `sink_results` upserts into Postgres; `sink_alerts` posts the webhook.
- **Alternative:** the worker writes Postgres itself, in the same step as the triage.
- **Alternative wins when:** the write must be transactional with other state the service owns, or a reader needs to see the row the moment the worker finishes.
- **Cost of the choice:** the table trails the topic. Two things read that table in the worker and inherit the lag: skip-if-unchanged and the "was it already P1" check. Both fail in the safe direction (an extra model call, a repeated alert).
- **Where:** `connect/streams/sink_results.yaml` (version guard `WHERE triage.version <= EXCLUDED.version`; a write it skips is logged and counted, see "The version the sink guards on"), `internal/worker/handler.go` (`outputs`), `internal/store/queries.go` (`Prior`). The worker's database role is read-only (`worker_ro`, granted in `db/migrations/0001_init.sql`).
- **Sources:** the choice and its cost were first written down in commit 575bf3e; the sink streams date from the base code (PR #2) and the read-only role from acc9284. Measured: the README's "Failure drills" table, rows "Worker killed mid-record" (one row per CVE, no dead letters) and "Exploited flaw in a product we run" (the same record again makes no model call; a changed one sends no second alert). That the lag fails safe is reasoning; no run timed it.

## 2. One topic with a label, or a topic per label

- **Chosen:** a topic per lane on the way in (`cve.priority`, `cve.standard`, `cve.ignored`), one topic with a status field on the way out (`triage.results`), plus `triage.alerts` and `triage.dlq`.
- **Alternative:** one `cve.enriched` topic with a `lane` field; consumers filter.
- **Alternative wins when:** labels change often or there are many of them; a new label is then a value, not a topic, an ACL and a consumer group.
- **Why split the input:** lanes differ in who consumes them and how fast. The worker subscribes to priority and standard; nothing subscribes to ignored (it is an audit trail), so ignored records cost no consumer work at all. Lag is per topic, so "priority is behind" is one number.
- **Why not split the output:** every result has the same schema and the same sink. Status and priority are columns.
- **Each lane has its own worker:** `worker-priority` and `worker-standard` are two deployments of one binary with separate consumer groups, so a backlog in standard does not delay priority. With the bundled CPU model they still share one model server, which serves one call at a time.
- **Where:** `connect/streams/enrich_route.yaml` (output `switch`), worker topics in `internal/config`.
- **Sources:** the topics and the two worker deployments are in the outline (PR #1) and `docker-compose.yml`; the reasons were written down in commits 575bf3e and 5c5a8af. One call at a time is the `LLM_MAX_CONCURRENCY` default of 1 (`internal/config/config.go`; derivation in `docker-compose.yml`, commit 2f62819). Measured: the "Standard lane" row of the README's drills table. That nothing consumes `cve.ignored` can be checked by search: outside the docs only `enrich_route.yaml` (which writes it), `dev/topics.sh` (which creates it) and the drill helper `scripts/lib.sh` (which counts it) name it.

## 3. One model call or several steps

- **Built:** both, behind `TRIAGE_MODE`. `multi` (default): route, extract with up to 2 repairs, decide, and a second extraction when a softer check fails. `single`: one call returns class, facts with quotes, priority and rationale; at most one repair.
- **What is shared:** everything after the model answers. Quote and version validation, the publisher-product merge, the inventory match, the scan findings, the same-package and breaking-change questions, the hard bounds, the named checks, the unchanged check and the P1 alert are the same functions in both modes.
- **What the steps buy (multi):** route can stop early before the two expensive calls. Decide never sees advisory text, only validated facts, so a third-party page cannot argue for a priority.
- **What single gives up, and what replaces it:** the model reads untrusted text in the same call that produces its priority. In its place the priority is recomputed by rules from the validated facts and compared: more than one level apart goes to review at the rule priority. What is left: inside the hard bounds a page can still move the priority by one level (P3 to P2 on something we run; P2 to P1 only with KEV or a call path, since the bounds cap the rest at P2). There is no second opinion, so a result that would be verified goes to review. A failed check gets one repair, then the rules decide and nothing from the model is stored.
- **Single wins when:** the model is large enough to hold the whole task (a hosted model), or calls are billed and latency per record matters. One call sends the sources once; the loop sends them for route, extract and every repair.
- **Multi wins when:** the model is small and the route step can stop early. After the one repair, a single answer whose product survived validation is kept with the rejected fields cleared (evidence guard `cleaned`), as multi mode does; only invalid JSON or a rejected product ends as `extraction_failed`. Before that change a failure in one field cost the whole answer, and a 4B model lost a quarter of the dev rows that way (table below).
- **Measured (10 December 2026, draft labels, `qwen3.5:4b`, host Ollama):** on 43 dev rows single took 9.0 s and 1.4 calls per CVE, multi 12.0 s and 4.1 calls; extraction fields were level (in inventory 95% both, affected 83% against 88%); exact priority was 46% for single against 58% for multi. On 22 test rows: 10.3 s against 13.3 s, priority 50% against 63%. Not run against a hosted model: there is no key. Full tables under "Prompts, measured on the labelled set". On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.
- **Where:** `internal/triage/pipeline.go` (`Run`, `matchInventory`), `single.go` (`runSingle`, `ask`, `comparePriority`), `route.go`, `extract.go`, `decide.go`, `verify.go`.
- **Sources:** single mode was added in commit 34983e2; the measured line above was committed in 7416c10, from `go run ./cmd/eval score` with `-mode single` and `-mode multi` on the labels of that day. The runs' output is not kept in the repository, so the numbers can be re-run but not re-read. The bounds that cap a single answer are `Bounds` in `internal/triage/decide.go`.

## 4. Worker on a topic, or a service called directly

- **Chosen:** the worker consumes topics. Connect never calls it.
- **Alternative:** Connect calls the model service over HTTP inside a `branch`.
- **Alternative wins when:** the step is one fast call and the pipeline should stay a single config file with no second deployable.
- **Why not here:** a triage takes seconds to a minute and several calls. Inside a `branch` that time holds up the Connect pipeline, and retries, repair and confidence branching would have to be written in Bloblang. On a topic, a model outage becomes consumer lag: the breaker closes a gate, the consumer stops polling, nothing is failed or dead-lettered, and work resumes from the committed offset. The gate reopens only when a canary completion is answered, not when `/models` answers: an endpoint out of quota (429) still lists its models. One 429 opens the breaker; only 400, 413 and 422 are treated as the record's own fault.
- **Cost:** one more service to run, and results are asynchronous.
- **Where:** `internal/kafka/consumer.go` (`Gate`, `Down`), `internal/llm/breaker.go`, `cmd/worker/main.go`.
- **Sources:** the gated consumer is in the base code (PR #2, commit cdecf86) and the breaker came with the model workflow (f4c0f45). Measured: the README's drills table, rows "Model unreachable" (`make drill-model-down`: breaker open within 1 s, dead letters unchanged, work resumed by itself) and "Model endpoint answers 401/403" (held, not dead-lettered), both from commit efb63e1. "Seconds to a minute" per triage is the drills' observed range ("Standard lane" row: 4 model calls, 71 s).

## 5. Retry invalid output in the service, or dead-letter it

- **Chosen:** both, split by cause. Invalid model output is repaired in the service (the failed checks are sent back, at most `MaxRepairs` times) and, if still unusable, becomes a normal result with status `extraction_failed` and a rule-based priority. A failed dependency is retried with backoff. Only a record that cannot be parsed, or one that keeps failing while its dependencies are up, goes to `triage.dlq`.
- **Alternative:** dead-letter on the first invalid answer and reprocess later.
- **Alternative wins when:** invalid output is rare and a person or a bigger model handles the dead-letter topic. It keeps the hot path to one call.
- **Why not here:** small local models fail validation often (see the numbers above). A dead-letter topic that takes a third of the traffic is a second pipeline. And a CVE that is exploited and in the inventory must produce a P1 even when extraction fails; a dead-lettered record produces nothing.
- **Where:** `internal/triage/extract.go` (repair loop), `validate.go`, `decide.go` (`FallbackPriority`), `internal/kafka/consumer.go` and `dlq.go`.
- **Sources:** the repair loop, `MaxRepairs` and `FallbackPriority` came with the model workflow (commit f4c0f45; `FallbackPriority` was planned in the outline, PR #1). "Fail validation often" is the "Model choice, measured" table below (commit c268fce): 71%, 34% and 31% of calls passed validation on the three small models, so even the best sent 29% of its answers back for repair. Dead-lettering only what cannot be parsed is the README drill "Poison records" (`make drill-poison`, commit efb63e1).

## 6. Cost control: filter in Connect, batch, or gate on confidence

- **Chosen:** filter in Connect first, then confidence gating in the worker. No batching of model calls.
- **Filter (measured on the recorded sample):** 60 records in, 25 to the priority lane, 35 ignored, 0 standard. The model never sees the 35. Lanes are fixed rules: rejected or empty, older than `MAX_AGE_DAYS` and not exploited, product in inventory, KEV plus a vendor or missing product data, EPSS, then CVSS 7 or more for a vendor match or missing product data.
- **EPSS is now itself gated:** the lookup runs only when the lane still depends on it (measured: 5 of 11 synthetic cases made the call; by rule, none of the 25 sample records with a product hit do).
- **Skip-if-unchanged:** a record whose input hash and prompt version match the stored result makes no model call.
- **Confidence gating:** the second extraction runs only when a softer named check fails (see "Confidence: named checks" below). A check that means a person must look sends the result to review; every check passing publishes.
- **Alternative, batching:** several CVEs per prompt. Wins with a hosted model billed per request or with a large context. Not used: one bad item spoils the whole answer, quote validation per item gets harder, and the context does not hold several advisories: compose sets 8,192 tokens (Ollama defaults to 4,096), and `FETCH_MAX_CHARS` in `docker-compose.yml` is derived so that two pages of one CVE and one repair just fit.
- **Alternative, gate everything on confidence:** run a cheap model on all records and escalate. Wins when the feed cannot be filtered by rules. Here the inventory is a better filter than any model and costs nothing.
- **Where:** `connect/streams/enrich_route.yaml`, `internal/triage/confidence.go` (`check`), `pipeline.go` (`Prior` check).
- **Sources:** the lane rules, the EPSS gate and both filter measurements are from commit 575bf3e: the 60 records are `seed/nvd_sample.json`, and the lane rules are tested in `connect/tests/enrich_route_test.yaml` (`make test-connect`). The named checks replaced the score in commit f39f7fb (measured under "Confidence: named checks" below). The live-feed volumes that the filter has to absorb are under "A vendor name alone fills the standard lane" further down. The 4,096-token Ollama default is under "What surprised us", and the refused long prompt under "A long prompt is refused, not cut".

## Confidence: named checks, not a score (11 December 2026)

- **Built:** the weighted score (0.4 quotes, 0.2 model, 0.2 agreement, 0.2 source; publish at 0.8, review below 0.5) is gone. No weight or threshold had a measurement behind it. In its place, `check` in `internal/triage/confidence.go` runs named checks, each with a plain-English reason stored on the result as `failed_checks`.
- **Review (a person must look):** no filled-in field is backed by a quote found in the sources; the extracted product is not one the CVE's publisher lists; the router said hobby project but we run the product or it is exploited.
- **Verify (a second extraction):** some filled-in fields had no quote and were cleared; a version no source or no accepted version quote contains was dropped (named by field and index, never by its text); the model stated no versions, preconditions or mitigation; the publisher lists no product; the router could not classify; no advisory page was read. The capacity cost of counting the source check's drops too, measured on the 527 stored results of 12 multi-mode eval runs and their logs (13 December 2026, no model run): the check fired on 6 results (2 CVEs), and all 6 had a second extraction anyway, because no advisory page was read, so 0 more second extractions, on 0 CVEs. The stored runs predate the per-value quote check, so a run on the current prompts may differ.
- **A failed second extraction is retried on its own, then reviewed (13 December 2026).** Every other failed call holds the whole record, which runs every step again. Verify is the last call and only checks a result that already exists, so only it is tried again (`VERIFY_RETRY_MAX`, default 3 = `RETRY_ATTEMPTS`; first wait `VERIFY_RETRY_BACKOFF`, default 15 s = `BREAKER_COOLDOWN`, doubling to `RETRY_MAX`, full jitter) and the first result is kept. When every try fails, the result goes to review with the reason `verify_error` and a warning is logged. A 4xx the request itself causes (status 400: prompt too long) fails the same way every time, so it goes to review at once. Each failed try logs the CVE and the try and counts in `triage_verify_failures_total{reason}` (`timeout`, `rate_limit`, `5xx`, `other`); a give-up counts as `exhausted`. Worst case for one record: 3 tries x 3 calls (one extraction, two repairs) x `LLM_TIMEOUT` 330 s, plus waits of at most 15 + 30 s, about 50 minutes on one partition. The consumer allows it: franz-go heartbeats in the background (session timeout 45 s, rebalance timeout 60 s), has no poll-interval limit, and does not block a rebalance while a record runs. If the partition moves meanwhile, the record is triaged again by its new owner; the sink's version guard keeps one row per CVE. A verifier on the main model shares its breaker; while the breaker is open the call is refused without reaching the model, and only the consumer's gate probes and closes it, so a jittered retry would be refused again. That record is held like any other refused call instead (`TestVerifyBreakerOpenHoldsRecord`). A replay of a `verify_error` result makes no call: its input hash and prompt version are stored, so the worker skips it (`TestVerifyErrorReplayIsSkipped`). The CVE is verified again at its next re-triage: a changed record, a KEV add, a changed scan or holder set, or a new prompt version.
- **Accepted: a `verify_error` result is not verified again on its own (13 December 2026).** It stays in review, where a person already sees it, until the CVE is re-triaged or a person acts. A timed re-verify would spend model time on NVD overlap re-reads during the same outage, and a separate re-verify path is new machinery. To revisit if `verify_error` rows pile up in drills.
- **Dropped:** the model's self-reported confidence. Code cannot check it. It is still stored on the extraction.
- **Known cost:** "no advisory page was read" fails on every row where fetching returns nothing, including every eval row run without `-pages` (eval does not fetch). In multi mode those rows make a second extraction; in single mode they go to review.
- **Vendor pages are labelled, not required (13 December 2026).** Each page read carries `vendor_evidence`: `nvd_tag` (NVD tagged the reference "Vendor Advisory"), `repo_org` (a `github.com/<org>/` page whose org owns a matched Go module, not one matched on a name alone; other ecosystems name no repository), `domain_alias` (a domain the vendor owns under another name, two vendors, each from a measured miss, in `internal/fetch/selectrefs.go`), `domain` (the page's registered domain, below the public suffix, is the vendor's whole name or one word of it, at any length; a substring of the host no longer counts, so `fortinet.attacker.example` is not Fortinet's), or empty. `triage_source_evidence_total` counts them. Making a vendor page a check (no vendor page: review) was measured first and not turned on: it had to add 1.5 to 3 review rows a day and cost at most one published dev row. Replay of 5 to 11 December (NVD records, two pages fetched per CVE, rows routed with the word keys and not already in review), rows a day with no vendor page: substring rule 26.1 (seed inventory) and 45.1 (889 keys); registered domain 26.3 and 86.7; with the other evidence 16.0 and 27.4, then 15.7 and 26.9 once the length floors on the name went. On eval, 4 of the 29 published dev rows would go to review (CVE-2026-146813, -146815, -999001 on `github.com/MISP/MISP`, CVE-2026-104881 on `github.com/contao/contao`): each is the publisher's own repository, which `repo_org` cannot see for a hand-listed asset or a Composer package. In the replay, 129 of the 192 rows at 889 keys (62 of 112 with the seed inventory) read a GitHub page under an organisation spelled as the CVE's vendor (MISP, contao, fb55, tox-dev); 21 have no vendor to compare; the other 42 are VMware's Salt on `saltproject.io` (20), Adobe on `msrc.microsoft.com` (5), `git.kernel.org` (3), `www.ibm.com` (2, a three-letter name the length floor then missed), `docs.cirrus-link.com` (2) and ten single rows, among them third-party pages (`patchstack.com`, `seclists.org`, Red Hat errata for upstream projects).
- **Measured (11 December 2026, draft labels, `qwen3.5:4b`, thinking off, host Ollama, 43 dev rows of the 10 December 2026 split, so not comparable with runs on the current split, multi mode):** before (saved v5 run, score gates): 42 published, 1 review, 16 through the second extraction, 3.9 calls and 10.8 s per CVE; published rows 95% acceptable priority (40/42), affected 88%, fixed versions 92%. After (named checks): 35 published, 8 review (6 the second extraction disagreed, 2 name-only matches), 41 through the second extraction, 4.7 calls and 15.7 s per CVE; published rows 94% acceptable priority (33/35), affected 91%, fixed versions 97%. The same two published rows have an unacceptable priority in both runs. Every row failed "no advisory page" (eval does not fetch); 16 also failed "nothing stated"; no review check fired. One run each, so a few rows either way is noise. The test split was not run. Re-run 12 December 2026 on the merged branch (v5.1: a P1 needs KEV or a call path; the redrawn split, so 44 different dev rows and not comparable): 29 published, 15 review, 36 through the second extraction, 4.9 calls and 20.7 s per CVE; published rows 93% acceptable priority (27/29), affected 82%, fixed versions 96%.
- **Measured with recorded advisory pages (13 December 2026, commit d19e97c (run on the same change before it was rebased; the rebase brought only report-line lint fixes to `cmd/eval`), draft labels, `gemma4:e4b-it-q4_K_M`, reasoning off, host Ollama with its default 4,096-token context, multi mode, the 102 dev rows of the 13 December split, prompts v5.4+link-v4+breaking-v2+notes-v3+fixline-v2):** `eval pages` with `FETCH_MAX_REFS=1` (the worker reads 2) recorded 141 pages for the 153 scored rows, 550,929 bytes of cleaned text, in 134.0 s, one request at a time. 12 rows got no page: 6 FortiGuard links redirect to `http` and the fetcher allows only `https`, 5 rows name one HP page that timed out after 10 s, 1 SAP note had no readable text. On dev, 95 of 102 rows have a page; fetching took 0.84 s per row (paid once, at recording). The `eval score -pages` run: 74 published, 15 review, 12 refused by Ollama (status 400, prompt longer than the 4,096-token context; 9 of the 12 carried a page at the 7,300-character cap, which is derived for the 8k context in `docker-compose.yml`), 1 extraction failed; 15 through the second extraction. 3.9 calls, 5,894 tokens in, 872 tokens out and 27.8 s per CVE (2,840 s for 102 rows). All rows (the 13 with no result count as wrong): acceptable priority 73% (75/102), exact 48%, affected 80%, fixed versions 50%. Published rows (74, above the 50-row bar): acceptable priority 83% (62/74), exact 55%, affected 93%, fixed versions 51%, remediation 83%. "No advisory page was read" fired on 7 rows (the 7 dev rows with no page) instead of every row; the other checks: 7 cleared unquoted fields, 5 nothing stated, 5 name-only matches, 5 package-context rejections, 4 unconfirmed possible matches, 2 products the publisher does not list. Quote guard, every attempt counted: 137 rejected fields (71 quotes it did not accept: 36 `affected_ranges`, 33 `fixed_versions`, 2 `preconditions`; 53 fields with no quote: 20 `fixed_versions`, 18 `preconditions`, 11 `mitigation`, 4 `affected_ranges`; 10 version errors; 3 quotes too short), and 12 answers not valid JSON. None of the recorded pages contains the `<<<` or `>>>` delimiters. There is no run without pages on this split and these prompts, so this is not a before and after: the latest stored no-page run of this model (the 44 dev rows of the 12 December split, prompts v5.2) had 27 published, 17 review, 5.4 calls, 5,233 tokens in and 13.8 s per CVE, and on the 25 rows in both dev splits "no advisory page" went from 25 rows to 1, published from 15 to 18 and review from 10 to 4, with 3 refused as too long.
- **Routes not taken (no choice made):**
  - (a) Fitted weights (logistic regression on the check outcomes). Needs a few hundred reviewed rows, with dev and test kept apart; the 153 scored draft labels here are far too few. Costs a training step and a refit whenever prompts change.
  - (b) Keep a score, calibrate its thresholds on dev, report published precision on test. Needs the dev/test split reviewed, not draft. Costs little code; with 102 dev rows one CVE is still about a point (100 / 102).
  - (c) Everything to review until reviewer decisions exist. Needs nothing. Costs reviewer time on every row; it is also how the labels for (a) and (b) would be gathered.
  - (d) Always run the second extraction and publish only on agreement. Needs no labels. Costs one more extraction call on every CVE that reaches the model (multi mode averaged 3.9 calls per CVE on dev, v5).
  - (e) Keep the named checks and count, per check, how often a reviewer overturns a result it let through. Needs the reviewer's verdict stored per row, which the board does not record today. Costs a column and a report.

## Model choice, measured

Default: `gemma4:e4b-it-q4_K_M-text`, the GGUF build `gemma4:e4b-it-q4_K_M` (the one Ollama serves on Linux; a bare `gemma4:e4b` is an MLX build on a Mac) without its image/audio projector and draft model, which the bundled Ollama loads under its memory limit; the host opt-in runs the published tag itself, with thinking off (`LLM_REASONING_EFFORT=none`). Both are the config defaults; either can be changed by env var.

Same 16 CVEs from the recorded sample, Ollama on the host (Apple silicon, not in Docker), temperature 0, thinking off, one record at a time, phase 4 code.

| Model | Calls | Valid JSON | Passed validation | Repairs | Mean s/call | p95 s/call | Outcome (16 CVEs) |
|---|---|---|---|---|---|---|---|
| `qwen3.5:4b` | 63 | 100% | 71% | 15 | 3.3 | 7.9 | 15 published, 1 extraction failed |
| `nemotron-3-nano:4b` | 105 | 100% | 34% | 47 | 3.9 | 7.3 | 12 published, 4 review |
| `gemma4:e2b` | 86 | 69% | 31% | 40 | 1.9 | 4.2 | 4 published, 5 review, 7 extraction failed |

- With thinking left on, nemotron returned empty content and qwen returned no valid JSON at all.
- Not measured: whether the published answers are correct. The labelled set for that, `eval/labels.json` (20 CVEs then, 153 scored rows since 13 December 2026), exists as a draft awaiting the owner's review; no score against it is reported here. "Published" here means "passed every check", not "right".
- The stricter evidence check added in phase 5 was not re-benchmarked.

## Models looked at (10 December 2026)

Searched the Ollama library and Hugging Face on 10 December 2026; every line is from a fetched page, not memory. No choice is made here. IBM models were left out on request. Machine: Apple M4 Pro, 24 GB; the compose Ollama runs CPU-only in a 10 GB VM.

| Model (tag run) | Base, publisher | Licence | Params | Quant, download | Why on the list | Source |
|---|---|---|---|---|---|---|
| `qwen3.5:4b` | Qwen3.5-4B, Alibaba (Feb 2026) | Apache-2.0 | 4.5B | nvfp4, 4.0 GB | current default | ollama.com/library/qwen3.5 |
| `numind/nuextract3:Q4_K_M` | fine-tune of Qwen3.5-4B, NuMind (Apr 2026) | Apache-2.0 | 4.2B | Q4_K_M, 3.4 GB | trained for structured extraction; its card reports 0.651 against 0.417 for Qwen3.5-4B on NuMind's own 600-document benchmark (not public yet) | ollama.com/numind/nuextract3, huggingface.co/numind/NuExtract3 |
| `nemotron-3-nano:4b` | NVIDIA | see library page | 4.0B | nvfp4, 2.9 GB | small, already benchmarked here | ollama.com/library/nemotron-3-nano |
| `gemma4:e2b` | Gemma 4, Google | Apache-2.0 | effective 2B | 7.5 GB | small, already benchmarked here | ollama.com/library/gemma4 |
| `qwen3.5:9b` | Qwen3.5-9B, Alibaba (Feb 2026) | Apache-2.0 | 9.7B | nvfp4, 7.6 GB | same family, one size up | ollama.com/library/qwen3.5 |
| `hf.co/unsloth/Qwen3.5-9B-GGUF:Q8_0` | same weights, Unsloth GGUF | Apache-2.0 | 8.95B | Q8_0, 10 GB | second quant level of the same model, to see what quantisation costs | huggingface.co/unsloth/Qwen3.5-9B-GGUF |
| `gemma4:12b` | Gemma 4 12B, Google (May 2026) | Apache-2.0 | 12.4B | nvfp4, 7.7 GB | mid size from another family | ollama.com/library/gemma4, huggingface.co/google/gemma-4-12B-it |
| `hf.co/unsloth/Qwen3.8-27B-GGUF:UD-IQ4_XS` | Qwen3.8-27B, Alibaba (Aug 2026), Unsloth dynamic GGUF | Apache-2.0 | 27.3B | IQ4_XS, 15 GB | the largest that fits 24 GB with room for context | huggingface.co/unsloth/Qwen3.8-27B-GGUF |

Looked at and not pulled: `unsloth/gemma-4-26B-A4B-it-GGUF` (UD-IQ4_XS 13.6 GB; next large model to try), `unsloth/Inkling-2-Mini-GGUF` (15.7 GB at IQ4_XS), `unsloth/Qwen4-35B-A3B-GGUF` (about 32 GB at IQ4_XS, does not fit), `LiquidAI/LFM2-1.2B-Extract-GGUF` (licence is "other"), `numind/NuExtract-2.0-8B-GGUF` (MIT, older). All the models above ship with thinking on by default; every run here turned it off (`reasoning_effort: none`).

Decision models (answer a fixed question with a label, no text generated; Ollama `/v1/systemone`): `d3:2b` and `d3:4b` (vLLM Semantic Router, Apache-2.0, 3.1 and 5.6 GB) and `pplx-decider-flash:4b` (Perplexity, built on Qwen3.5-4B, Apache-2.0, 5.6 GB).

## Prompts, measured on the labelled set (10 December 2026)

**The labels are a draft** (65 scored rows, one author, not reviewed), so every accuracy below is a first reading. `qwen3.5:4b`, thinking off, temperature 0, host Ollama (not Docker), default 4,096-token context, one record at a time, no advisory pages fetched. Dev is 43 rows, test 22: one row is 2.3 points on dev and 4.5 on test. Two baseline runs of the same code on dev differed by up to one row per field and three points of priority, so a change of one or two rows is noise. On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.

Before is prompt v3 as merged. After is v4 (`single-v2`) plus the single-call keep-cleaned change.

| Run | Rows | Calls/CVE | Tokens in / out per CVE | s/CVE | First answer valid | Repairs | Bad JSON | Product | In inventory | Affected | Fixed versions | Fix kind | Priority exact | Priority acceptable |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| multi, dev, before | 43 | 4.6 | 3347 / 923 | 18.3 | 29% | 58 | 0 | 97% | 95% | 83% | 86% | 83% | 55% | 97% |
| multi, dev, after | 43 | 4.1 | 3558 / 600 | 12.0 | 53% | 29 | 0 | 97% | 95% | 88% | 93% | 90% | 58% | 95% |
| multi, test, before | 22 | 4.3 | 3011 / 776 | 17.5 | 44% | 24 | 0 | 95% | 100% | 81% | 95% | 81% | 59% | 86% |
| multi, test, after | 22 | 4.3 | 4116 / 652 | 13.3 | 28% | 22 | 0 | 95% | 100% | 90% | 81% | 81% | 63% | 95% |
| single, dev, before | 43 | 1.8 | 2052 / 633 | 13.3 | 23% | 33 | 0 | 69% | 69% | 62% | 62% | 60% | 37% | 65% |
| single, dev, keep-cleaned only | 43 | 1.8 | 2055 / 625 | 11.5 | 23% | 33 | 0 | 95% | 95% | 83% | 88% | 81% | 48% | 90% |
| single, dev, after | 43 | 1.4 | 2214 / 491 | 9.0 | 62% | 16 | 0 | 97% | 95% | 83% | 90% | 88% | 46% | 88% |
| single, test, before | 22 | 1.8 | 2241 / 681 | 14.2 | 18% | 18 | 0 | 81% | 81% | 77% | 68% | 72% | 54% | 72% |
| single, test, keep-cleaned only | 22 | 1.9 | 2308 / 706 | 13.2 | 13% | 19 | 0 | 100% | 100% | 90% | 81% | 77% | 68% | 90% |
| single, test, after | 22 | 1.5 | 2509 / 550 | 10.3 | 45% | 12 | 0 | 95% | 100% | 90% | 72% | 77% | 50% | 81% |

What the numbers support:

- **Cheaper, on both splits.** Multi mode went from 18.3 to 12.0 s per CVE on dev and 17.5 to 13.3 on test, with a third fewer output tokens. Single mode: 13.3 to 9.0 and 14.2 to 10.3.
- **Field accuracy: no clear change.** On dev every field is equal or up by one to three rows. On test "affected" is up two rows, "fixed versions" is down three, the rest unchanged. That is the dev-to-test gap: the gain in first answers passing validation (29% to 53% on dev) did not carry over (44% to 28% on test).
- **Why fixed versions fell on test:** the new rule "X in 'before X' is a fixed version" made the model list versions the label does not (lower bounds such as `19.3`, and versions for a row labelled as stating none). It is a real side effect of change 2, seen only after the one test run, and it is left in rather than tuned against test.
- **Single mode was mostly broken by its own strictness, not by the model.** The keep-cleaned change alone took dev "in inventory" from 69% to 95%. With it, single is level with multi on the extraction fields at 9 to 10 s per CVE and 1.4 to 1.5 calls. Its priority is weaker than multi's (46% and 50% exact against 58% and 63%).

Prompt and validator changes, one at a time, multi mode on dev (each row adds to the one above):

| Run | Rows | Calls/CVE | Tokens in / out per CVE | s/CVE | First answer valid | Repairs | Bad JSON | Product | In inventory | Affected | Fixed versions | Fix kind | Priority exact | Priority acceptable |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline (v3) | 43 | 4.6 | 3347 / 923 | 18.3 | 29% | 58 | 0 | 97% | 95% | 83% | 86% | 83% | 55% | 97% |
| 1. blank placeholders are not failed checks (code) | 43 | 4.4 | 3102 / 830 | 16.4 | 40% | 47 | 0 | 97% | 95% | 83% | 88% | 83% | 55% | 97% |
| 2. + range wording rule | 43 | 4.6 | 3576 / 923 | 18.1 | 40% | 52 | 3 | 97% | 95% | 83% | 93% | 83% | 53% | 90% |
| 3. + tighter evidence rule | 43 | 4.4 | 3455 / 784 | 15.0 | 40% | 46 | 0 | 95% | 93% | 86% | 88% | 86% | 48% | 88% |
| 4. + two worked examples | 43 | 4.0 | 3495 / 564 | 11.1 | 55% | 28 | 0 | 97% | 95% | 88% | 93% | 88% | 55% | 95% |

- Change 1 is code, not prompt: `""`, `"null"`, `"none"` in a list or a bound, and an evidence entry for a field left empty, are dropped before the checks instead of costing a repair call.
- Changes 2 and 3 alone are inside the noise. Change 4, two worked examples from invented products, is the one clear step: invented version numbers ("7.4.0 through 7.4.8" answered with 7.4.9) nearly disappeared from the rejections (114 to 0 on dev).
- **Tried and reverted:** the decide rubric as a four-row table with tie-breaks. On the same saved extraction it moved exact priority from 55% to 62% but acceptable from 97% to 93%, and in a full run to 58% and 88%: the 4B model started answering P1 for high-severity rows that are not exploited. A second wording (cut-offs named by field) was worse (51%, 86%). The decide prompt is unchanged from v3.
- **Disclosure:** the rejection reasons of the baseline test run were read once before the dev ones. The pattern acted on (invented upper bounds) is also the largest rejection reason on dev. No test row was read when writing a prompt.
- What was left was mostly not a prompt problem. Three gaps, and what became of them (code only, no prompt or model input changed):
  - **Fixed: a publisher product under another vendor name was not matched** (Spring Framework filed under "Spring" where the inventory says "VMware"; Debian's redis). `Lookup` required the vendors to agree. Now an agreeing vendor still narrows the answer, and when none agrees the product name alone decides, as the Connect lane rule already did. Both dev rows (CVE-2026-41840, CVE-2022-0543) now match their asset; "in inventory" on dev went from 95% (41/43) to 100% (43/43). The cost: a generic product name can match another vendor's product, so such a match is marked (`matched_by: name_only` on the asset) and the result always goes to review with that reason first and any other reasons after it, in both modes; its priority is not changed. Both rows went to review for that reason in the last dev run.
  - **Fixed for the wordings seen: "3.13.2 and below" read as a lower bound.** A range holding only a lower bound X is moved to the inclusive upper bound when a source states X as "X and below", "X and earlier", "through X" or "up to X" (`upperBoundAsLower`, in validation). Unit-tested on the wording of CVE-2025-69223 and CVE-2024-23897. In the one live run of CVE-2025-69223 the model did not repeat the misreading (its range was dropped for lack of a quote and the publisher's range confirmed the asset), so the live run does not show the fix at work. A lone lower bound that the same answer also lists as a fixed version is moved to the exclusive upper bound ("before 5.3.50", fixed in 5.3.50, read as "from 5.3.50"), unit-tested only. Another wording, or any other wrong range from the model, can still clear an asset.
  - **Tried and reverted: letting the publisher's range overrule a model range that clears an asset.** On dev it helped no row and turned one correct "not affected" into "affected" with a bump proposed (CVE-2026-103004: the text says 16.3.0 to 16.3.7, the publisher says "< 16.3.8", we run 14.1.0). That is the loose publisher data the rule "confirm, never clear" was written for. Dev with it: affected 90% (39/43), against 88% before; without it that row is right again (not re-run). Superseded by the range rule below ("Publisher ranges and the advisory's ranges are judged together"): there the advisory's two-sided 16.3.0 to 16.3.7 outweighs the publisher's upper bound only, and CVE-2026-103004 stays "not affected".
  - **Tried and reverted: showing the publisher's version ranges to the model as a quotable source** (prompts v6 / single-v4; one sentence per range such as "Redis before 8.8.0 is affected.", the source added to both schemas). One dev run, multi mode, same settings, against v5:

    | Run | s/CVE | Tokens in / out | First answer valid | Repairs | Bad JSON | Product | Affected | Fixed versions | Fix kind | Priority exact | Priority acceptable |
    |---|---|---|---|---|---|---|---|---|---|---|---|
    | v5, dev (43) | 10.8 | not recorded | 59% | 24 | not recorded | not recorded | 88% | 93% | 90% | 55% | 95% |
    | v6 with publisher ranges, dev (43) | 16.7 | 4295 / 861 | 44% | 36 | 6 | 90% | 90% | 81% | 86% | 65% | 88% |

    Fixed versions fell five rows and two rows ended as `extraction_failed` (none before). Of the three rows it was meant for, one gained its fixed version (CVE-2026-123979) and two did not (CVE-2026-66373, CVE-2025-0282). The 4B model treated the extra sentences as more ranges to quote: rejected range quotes went from 9 to 21, and it listed upper bounds from them as fixed versions on rows where the label has none. Test was not run because dev was worse. The publisher's upper bound is now used in code instead, for the remediation target only (`FixFromRanges`; README, "Is the fix a breaking change?"): when the text names no fix, the bound of the publisher range holding our version becomes `upgrade` to that version or later, never `bump`, and `fixed_versions` is unchanged, so that column does not move. Recomputed over the saved dev and test runs with no new model run: CVE-2026-110264, CVE-2026-100104 and CVE-2026-66373 move from `mitigate` to `upgrade`, as labelled; CVE-2026-123979, CVE-2026-146813, CVE-2026-42055 and CVE-2026-48142 move to `upgrade`, which their labels accept beside `mitigate`; on the current inventory none moves to an action its label rejects.
  - The dev run after the first two fixes plus the reverted one (v4 prompts, same settings): product 97%, in inventory 100%, affected 90%, fixed versions 93%, fix kind 90%, priority exact 62%, acceptable 95%. Apart from "in inventory" every change is one or two rows, which is inside the noise. Test was not run.

### Follow-up: the fixed-version rule narrowed (11 December 2026, prompts v5 / single-v3)

The rule from change 2 now says what is *not* a fixed version: only the X of "before X" or "prior to X" and versions named as fixed count; the start of a range and the Y of "through Y", "Y and earlier" or "Y and below" do not. Multi mode, `qwen3.5:4b`, thinking off, host Ollama, one run each, draft labels.

| Run | s/CVE | First answer valid | Repairs | Affected | Fixed versions | Fix kind | Priority exact | Priority acceptable |
|---|---|---|---|---|---|---|---|---|
| v4, dev (43) | 12.0 | 53% | 29 | 88% | 93% | 90% | 58% | 95% |
| v5, dev (43) | 10.8 | 59% | 24 | 88% | 93% | 90% | 55% | 95% |
| v4, test (22) | 13.3 | 28% | 22 | 90% | 81% | 81% | 63% | 95% |
| v5, test (22) | 13.2 | 25% | 25 | 90% | 90% | 86% | 63% | 95% |

- **Test fixed versions recovered two of the three rows lost** (81% to 90%; v3 was 95%). Nothing else moved by more than a row.
- **Dev could not guide this.** Under v4 no dev row listed an extra fixed version; its four fixed-version errors are all missing ones. So one wording was written and run, not three, and dev only shows that narrowing cost nothing there.
- **The wording was written knowing the test failures** (a range's lower bound listed as fixed; "2.441 and earlier" treated as a fix), which were read when reporting the v4 test drop. The v5 test number is therefore not a clean held-out result; it needs confirming on rows not yet seen.
- **Not run:** "rule removed" as a comparison, and single mode on v5 (dev or test). Both were cut for time on a shared model server. The single-mode numbers above are v4 (`single-v2`); the shared rule changed, so they are one wording behind.
- The numbers in the tables above this section are v4 and are left as measured.

### Follow-up: known vendor names, "X and below" as an exclusive bound, publisher ranges in the prompt (12 December 2026, measured as prompts v7 / single-v5)

Three changes were measured together as v7. Multi mode, `qwen3.5:4b`, thinking off, host Ollama, one run, dev only, draft labels. On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split. One is kept, one is reverted, one is kept in single mode only, so multi mode ships the v5 prompts again (`PromptVersion` "v5.1" since the P1 rule, "v5.2" since the template cap, "v5.3" since the dev and test caps, "v5.4" since the extraction repair wraps the previous answer, "v5.5" since repair problems name a value by field and index rather than its text and a version no accepted quote contains is dropped on its own; the route, extract and decide prompts are the v5 text) and single mode ships `single-v5.5` (v5.1 for the P1 rule, v5.2 for the template cap, v5.3 taken by `fix/path-classes`, v5.4 for the P1 rule stated in the prompt, v5.5 for the same two changes; below).

- **Tried and reverted: known other vendor names match fully.** The v7 run had `"spring": "vmware"` in the inventory file's `aliases` and a `repackagers` list (Debian, Canonical, Ubuntu, Red Hat, SUSE, Fedora Project) whose names agreed with any asset's vendor, so CVE-2022-0543 (Debian's redis) and CVE-2026-41840 (Spring) matched fully instead of name-only. Reverted because a repackager's name agreeing with any vendor is too wide: a Debian-only CVE such as CVE-2022-0543 would fully match a redis we run from upstream or another distribution, with no review. Both rows are name-only matches again and go to review, as before v7.
- **Kept: a `to_excl` X stated as "X and below", "up to and including X" or "<= X" becomes `to_incl` X**, as a lone lower bound already did. Unit-tested; no dev row exercises it.
- **Kept in single mode only: the publisher's version ranges shown to the model** as an untrusted, non-quotable block pairing each matched asset's version with the publisher's ranges. v7 put it in the decide prompt (multi) and the one prompt (single); in multi mode it made the priority worse (below), so the decide prompt no longer carries it. Single mode keeps it unmeasured (`single-v5`).

| Run | s/CVE | Tokens in / out | First answer valid | Repairs | Affected | Fixed versions | Priority exact | Priority acceptable | Published / review |
|---|---|---|---|---|---|---|---|---|---|
| v5, dev (43) | 15.7 | 4542 / 812 | 64% | 32 | 93% | 93% | 60% | 95% | 35 / 8 |
| v7, dev (43) | 26.1 | 4943 / 873 | 58% | 37 | 93% | 93% | 53% | 79% | 35 / 8 |
| re-decide on the saved v7 extraction with the block | 2.6 per decision | 799 / 61 | | | | | 53% | 79% | |
| re-decide on the saved v7 extraction without the block (multi mode as shipped) | 2.2 per decision | 687 / 59 | | | | | 60% | 95% | |

- **The block alone moved nine priorities, all upward** (on the same extraction, every one returns without it): CVE-2026-104881 P4 to P3, CVE-2026-119348 P4 to P2, CVE-2026-123979 P3 to P1, CVE-2026-137194 P3 to P2, CVE-2026-14664 P2 to P1, CVE-2026-146813 P4 to P3, CVE-2026-41840 P3 to P2, CVE-2026-42055 P3 to P1, CVE-2026-44486 P2 to P1. On every one the code had already worked out "affected: yes"; the 4B model read the confirming ranges as a reason to raise urgency.
- **Extraction did not change in score.** CVE-2024-21762 and CVE-2025-59718 went from published to review ("the second extraction disagreed"), and CVE-2022-0543 and CVE-2026-41840 from review to published. The first pair is run-to-run variation in the second extraction (the block is not in the extract prompts); the second pair is the vendor-name change, since reverted.
- s/CVE rose from 15.7 to 26.1 with only about 9% more tokens; the cause was not checked (other work on the machine is possible), so the time is not a finding.
- **Multi mode as shipped is the v5 prompts**, so its last full run is the v5 dev row; the re-decide on the saved v7 extraction without the block gives 60% exact and 95% acceptable, the same as that row.
- **Not run:** single mode with the block, a full multi run after the reverts, and the test split.

### The P1 rule stated in the prompt: single mode only (13 December 2026)

Since v5.1 the rules hold any P1 without KEV or a call path down to P2, but the prompts did not say so: the model proposed P1 and the rules cut it. The change tells the model the rule. The decide prompt (multi) and the one prompt (single) both said P1 only when known_exploited is true or a code scan found a call path, otherwise P2 at most, and single mode's DEPLOYMENT block gained `code_scan_found_a_call_path`, shown only when a scan found one, since that prompt had no reachability fact. Both modes, `qwen3.5:4b`, thinking off, host Ollama, the 44 dev rows of the current split (one row is 2.3 points), one run per arm. The test split was not run.

| Run | Priority exact | Priority acceptable | Published / review | Model P1s cut to P2 by the rule | s/CVE | Tokens in / out | First answer valid | Repairs |
|---|---|---|---|---|---|---|---|---|
| multi, rule not in the prompt (v5.1) | 56% (25) | 90% (40) | 31 / 13 | 3 | 22.4 | 4360 / 730 | 56% | 37 |
| multi, rule in the prompt | 47% (21) | 68% (30) | 29 / 15 | 0 | 23.7 | 4466 / 732 | 55% | 40 |
| single, rule not in the prompt (single-v5.1) | 45% (20) | 86% (38) | 0 / 44 | 1 | 10.0 | 2862 / 503 | 43% | 25 |
| single, rule in the prompt | 50% (22) | 88% (39) | 0 / 44 | 0 | 10.5 | 2993 / 526 | 38% | 27 |

- **Multi mode keeps the old decide prompt.** With the rule in it, 11 of the 13 rows labelled P3 came back P2 (1 without it), and no P3 was exact (5 without it). The rationales read "does not meet P1 criteria", so the 4B model seems to treat "otherwise P2 at most" as "otherwise P2". That is 10 rows of acceptable priority lost, too many for one run's noise.
- **Single mode keeps the rule.** The difference is 2 rows exact and 1 row acceptable, within one run's noise, and the model now sees the call path that the rules use. No model P1 had to be cut. Every single-mode row goes to review in both arms (no advisory page is read in the eval, and single mode runs no second opinion), so this does not change what is published.
- **No arm had a rationale that argues for a priority other than the one stored.**
- **Not measured:** the call-path half of the rule, because the eval loads no reach findings, so only KEV can allow a P1 here; a unit test checks that the fact reaches the prompt. A second run per arm was also not done.

## The decide step as a classifier, measured

Same extraction for every row of a table (the saved multi-mode run), only the decide step repeated (`eval score -load ... -redecide -decider ...`). The rules always clamp the answer afterwards. On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.

| Decider | Dev exact | Dev acceptable | Test exact | Test acceptable | s per decision | Extra memory |
|---|---|---|---|---|---|---|
| (a) generative, `qwen3.5:4b`, v3 decide prompt | 55% | 97% | 63% | 95% | 1.6 | none (same model) |
| (b) rules only (`FallbackPriority`) | 48% | 97% | 68% | 90% | 0 | none |
| (c) `d3:2b`, choose a label | 69% | 97% | 81% | 90% | 0.4 to 0.5 | 3.1 GB |
| (c) `d3:2b`, ordered scale | 69% | 97% | 72% | 86% | 0.4 | 3.1 GB |
| (c) `d3:4b`, choose a label | 69% | 97% | 77% | 90% | 1.1 | 5.6 GB |
| (c) `d3:4b`, ordered scale | 69% | 97% | 72% | 86% | 1.1 | 5.6 GB |
| (c) `pplx-decider-flash:4b`, choose a label | 69% | 97% | 72% | 90% | 1.1 | 5.6 GB |
| (c) `pplx-decider-flash:4b`, ordered scale | 72% | 97% | 77% | 90% | 1.0 | 5.6 GB |

- Dev and test use different saved extractions (v3 prompts for dev, v4 for test), so compare within a column.
- The decision models were given the four-row priority table as their criteria. That table was written while looking at dev, so their dev numbers flatter them; test is the fairer column, and on 22 rows the spread between them (72% to 81%) is two rows.
- On test every decision model is one to four rows above the generative call on exact priority and one or two rows below it on acceptable. With draft labels and 22 rows that is a lead worth re-measuring, not a result.
- Seven dev rows are wrong for every decider: the priority is pinned by the rules from a wrong "affected" or "in inventory", which no decider can change. The test extraction has no such row.
- **What (c) costs:** a second model in memory (3.1 to 5.6 GB beside the extraction model); an endpoint that is Ollama's own (`/v1/systemone`), not OpenAI-compatible, so a second client and no hosted fallback; no rationale from the model (the code writes one from the facts: assets, affected, suggested action). It is not wired into the worker: `Options.Decide` exists and only `cmd/eval` sets it.

## Model screen (10 December 2026)

Ten dev rows, one run each, multi mode, v4 prompts, thinking off, host Ollama, 4,096-token context unless noted. **One row is 10 points, so this table can only rule a model out, not rank the rest.** Each GGUF from Hugging Face answered a raw JSON-schema request correctly before the run, so its chat template works. Output tokens per second is output tokens divided by wall time, prompt reading included. On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.

| Model | s/CVE | Calls/CVE | Output tokens/s | First answer valid | Bad JSON | Product | Affected | Fixed versions | Priority acceptable | Memory (`ollama ps`) | Download |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `qwen3.5:4b` (default) | 12.1 | 3.7 | 50 (full dev run) | 53% (full dev run) | 0 | 100% | 80% | 80% | 80% | 4.4 to 9.5 GB | 4.0 GB |
| `numind/nuextract3:Q4_K_M` | 10.1 | 3.5 | 44 | 72% | 0 | 100% | 70% | 60% | 90% | 8.0 GB (loaded with a 131,072-token context) | 3.4 GB |
| `nemotron-3-nano:4b` | 20.2 | 4.4 | 62 | 25% | 3 | 90% | 70% | 60% | 60% | 8.1 GB | 2.9 GB |
| `gemma4:e2b` | 7.1 | 5.0 | 190 | 16% | 0 | 100% | 70% | 60% | 90% | 8.3 GB | 7.5 GB |
| `qwen3.5:9b` | 19.7 | 4.2 | 55 | 53% | 3 | 90% | 70% | 50% | 70% | 10 GB | 7.6 GB |
| `hf.co/unsloth/Qwen3.5-9B-GGUF:Q8_0` | 43.8 | 3.9 | 24 | 58% | 3 | 90% | 70% | 50% | 70% | 7.9 GB as reported | 10 GB |
| `gemma4:12b` | 21.3 | 3.6 | 42 | 72% | 3 | 100% | 70% | 90% | 90% | 16 GB | 7.7 GB |
| `hf.co/unsloth/Qwen3.8-27B-GGUF:UD-IQ4_XS` | 97.8 | 3.6 | 9 | 54% | 3 | 90% | 70% | 70% | 70% | 13 GB | 15 GB |

- No model beat the 4B default on these rows. The larger ones were slower without being more accurate: the 27B quant took 98 s per CVE against 12 s.
- `nuextract3` (the extraction fine-tune of the same 4B base) had the most first answers pass validation (72%) at the lowest time per CVE, and lower "affected" and "fixed versions" than the default by one and two rows.
- `gemma4:12b` had the best "fixed versions" (9 of 10) at 21 s per CVE and 16 GB resident, the edge of what this machine can hold beside anything else.
- The Q8 and the default quant of Qwen3.5-9B gave the same accuracy to within a row; Q8 took twice as long (44 s against 20 s). On this evidence the heavier quant buys nothing here.
- `nemotron-3-nano:4b` and `gemma4:e2b` are ruled out again: 16% to 25% of first answers valid.
- Carried forward to three dev repeats and one test run: `nuextract3` and `gemma4:12b`, beside the default. The 27B model was removed from disk after the screen. Results are under "Screen survivors, full runs".
- **In the compose stack (CPU only, 10 GB VM): not measured for the new models.** Measured earlier for `qwen3.5:4b` on a 6-CPU VM: 40 to 165 s per call, 4 to 9 minutes per CVE (README). `nuextract3` is the same size and should be close (estimate). `gemma4:12b` held 16 GB on the host and its file is 7.7 GB, so it may not load in 10 GB and would be roughly three times slower per token if it did (estimate from parameter count). The 9B and 27B models are slower still or do not fit.

## Screen survivors, full runs (10 December 2026)

Multi mode, v4 prompts, thinking off, host Ollama. Three runs on dev (43 rows), one on test (22 rows). Draft labels. Each model also makes the route and decide calls here, so the priority columns are that model as decider. On the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.

| Run | Rows | Calls/CVE | Tokens in / out per CVE | s/CVE | First answer valid | Repairs | Bad JSON | Product | In inventory | Affected | Fixed versions | Fix kind | Priority exact | Priority acceptable |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `qwen3.5:4b`, dev, run 1 | 43 | 4.0 | 3495 / 564 | 11.1 | 55% | 28 | 0 | 97% | 95% | 88% | 93% | 88% | 55% | 95% |
| `qwen3.5:4b`, dev, run 2 | 43 | 4.1 | 3558 / 600 | 12.0 | 53% | 29 | 0 | 97% | 95% | 88% | 93% | 90% | 58% | 95% |
| `qwen3.5:4b`, dev, run 3 | 43 | 4.0 | 3493 / 563 | 11.2 | 55% | 28 | 0 | 97% | 95% | 88% | 93% | 88% | 58% | 95% |
| `qwen3.5:4b`, test | 22 | 4.3 | 4116 / 652 | 13.3 | 28% | 22 | 0 | 95% | 100% | 90% | 81% | 81% | 63% | 95% |
| `nuextract3:Q4_K_M`, dev, run 1 | 43 | 3.9 | 3462 / 501 | 11.3 | 50% | 29 | 0 | 97% | 95% | 83% | 86% | 81% | 53% | 83% |
| `nuextract3:Q4_K_M`, dev, run 2 | 43 | 3.9 | 3462 / 501 | 11.4 | 50% | 29 | 0 | 97% | 95% | 83% | 86% | 81% | 53% | 83% |
| `nuextract3:Q4_K_M`, dev, run 3 | 43 | 3.9 | 3462 / 501 | 11.4 | 50% | 29 | 0 | 97% | 95% | 83% | 86% | 81% | 53% | 83% |
| `nuextract3:Q4_K_M`, test | 22 | 4.1 | 3804 / 481 | 11.6 | 36% | 21 | 0 | 95% | 100% | 95% | 100% | 95% | 50% | 72% |
| `gemma4:12b`, dev, run 1 | 43 | 3.4 | 2974 / 594 | 16.2 | 81% | 12 | 4 | 95% | 95% | 83% | 90% | 81% | 60% | 90% |
| `gemma4:12b`, dev, run 2 | 43 | 3.4 | 2928 / 565 | 15.9 | 83% | 11 | 2 | 95% | 95% | 83% | 90% | 81% | 60% | 90% |
| `gemma4:12b`, dev, run 3 | 43 | 3.4 | 2967 / 569 | 16.0 | 81% | 12 | 2 | 95% | 95% | 83% | 90% | 81% | 60% | 90% |
| `gemma4:12b`, test | 22 | 3.1 | 2465 / 384 | 13.7 | 100% | 0 | 0 | 90% | 100% | 86% | 95% | 77% | 63% | 86% |

- **Run-to-run spread is small:** `nuextract3` gave the same answers three times; the other two moved by at most one row per field. Differences of one or two rows between models are still inside what 43 and 22 rows can show.
- **`nuextract3`** costs the same as the default (11 s per CVE, 8.0 GB resident because it loads with a 131,072-token context). Extraction is two to three rows lower on dev and one to four rows higher on test. As decider it is weaker on both splits (acceptable 83% and 72% against 95%).
- **`gemma4:12b`** has by far the most first answers valid (81% to 83% on dev, every one on test) and the fewest repairs, but it returned two to four non-JSON answers per dev run, takes 16 s per CVE on dev, and held 13 to 16 GB. Accuracy is within two rows of the default everywhere.
- **Neither is clearly better than `qwen3.5:4b` on accuracy.** What differs is cost and memory, and where each is weak.

## Options per step (no choice made)

The dev and test figures in this table are on the dev/test split drawn on 10 December 2026, so not comparable with runs on the current split.

| Step | Option | Measured for it | Measured against it |
|---|---|---|---|
| Route | `qwen3.5:4b` | asset class right on 100% of dev rows | none seen |
| Extract | `qwen3.5:4b`, v4 prompt | 11 to 13 s per CVE all steps, 4.4 to 9.5 GB; affected 88% / 90%, fixed 93% / 81% (dev / test) | half of first answers need a repair |
| Extract | `nuextract3:Q4_K_M` | same time; affected 95%, fixed 100% on test | affected 83%, fixed 86% on dev; weak if also used to decide |
| Extract | `gemma4:12b` | 81% to 100% of first answers valid, fewest repairs | 13 to 16 GB, 14 to 16 s, some non-JSON answers, unlikely to fit the 10 GB compose VM |
| Decide | generative, same model as extract | acceptable 95% to 97%, writes the rationale | exact 55% to 63%, 1.6 s |
| Decide | rules only | free, no model, acceptable 90% to 97% | exact 48% to 68%, rationale is a template |
| Decide | decision model (`d3:2b` smallest) | exact 69% dev, 72% to 81% test, 0.4 s | second model (+3.1 GB), Ollama-only endpoint, no hosted fallback, rationale from code, acceptable 90% on test, criteria written on dev |

Combined configurations that the numbers above describe, with what each would still need:

| Configuration | Calls per CVE | What it needs before it could be the default |
|---|---|---|
| One model, multi mode (today) | about 4 | nothing; it is what runs |
| One model, single mode | about 1.4 | priority is 8 to 13 points below multi on the local 4B model; meant for a larger hosted model, not measured (no key) |
| Extraction model + rules deciding | about 3 | reviewed labels, to know whether 90% acceptable is the rules or the labels |
| Extraction model + decision model | about 3 plus one decision call | a second client in the worker, memory for two models, reviewed labels, and a re-run on a test set larger than 22 rows |

## Tuning a small decision model: not done, and why

- **Not done.** The only labels are the 153 scored draft rows in `eval/labels.json` (88 of them hand-labelled from advisories on 13 December 2026), not reviewed; since 12 December 2026 the primaries of 12 rows are the model-made ones of `eval/labels.fable.json`, and the rows settled from vendor advisories keep the vendor-checked ones; in both label files every asset is a package name the scan produces, not a service name. Tuning on them would teach a model one unreviewed opinion, and using them for both tuning and testing would make the test meaningless.
- **What it would need.** (1) Reviewed labels: a few hundred decisions at least, spread over the four priorities, each with the facts the decider saw. The natural source is the board's review queue: every time a person confirms or changes a priority, store the facts JSON sent to the decide step, the model's proposal, the person's priority and who decided. Today the result row keeps the extraction and the final decision but not the reviewer's correction as a separate field. (2) A held-out test set that is never tuned on: the 51 test rows here once reviewed, plus newer CVEs. (3) A base model with open weights: Qwen3.5-4B (Apache-2.0) is the base of both the default model and `pplx-decider-flash`.
- **Method the tooling supports.** Ollama's documentation describes no way to tune a System One decision model; it documents importing a GGUF or Safetensors model with a Modelfile. So the route is a LoRA fine-tune of the base generative model to answer with one of P1 to P4, exported to GGUF and imported. Unsloth documents LoRA training on Apple silicon and GGUF export; it is a Python tool (3.11 to 3.13), so it would live outside this repository as a training job, not in the deliverable.
- **Bar to clear.** On the held-out test set, exact priority agreement clearly above both the generative decide call and the rules alone, with no drop in "acceptable" answers, at the same or lower latency. With 51 test rows one row is 2.0 points (100 / 51), so "clearly" needs a larger test set first.
- **Cheaper first step.** The off-the-shelf decision models were measured with the priority table as their criteria (below). That needs no training.

## Smaller choices made in this phase

- **Alert only when a CVE becomes P1.** The pipeline reads the stored priority (one query that replaced the unchanged-check query, so no extra round trip) and the handler skips the alert when it was already P1. Cost: the stored priority trails the topic, so two triages in quick succession can both alert; a P1 that goes to P2 and back alerts again; a result that moves from review to published at P1 does not alert a second time.
- **Publisher ranges and the advisory's ranges are judged together** (`match.Affected`, per asset). This replaced "publisher ranges confirm, never clear", which let the publisher only turn "unknown" into "affected". The rule:
  - "Up to X" (an upper bound only) is the range from the start to X.
  - "X and later" (no upper bound) counts as affected up to today. The fixed version is then looked for on the package's GitHub releases page (first page only): code keeps the releases whose notes name the CVE; the model (`notes-v3`) lists every release that fixes it, a backport to an older line included, each with the one item that says so and the heading of the section it sits under; code keeps the answer only when every release is on the page and every quote is in that release's text as the model was shown it (version, then notes) and names the CVE. A second, narrow model question (`fixline-v2`) then reads each quoted line: does it say this release fixes the CVE itself, not an earlier or incomplete fix of it, not a bypass of it? When the heading is in the release before the line, it is sent the release text from that heading up to the line, so a bare "[CVE] flaw" under "Security fixes" can be judged and a heading in between ("Known issues") is seen too; a heading not found there is not sent. A "no" or an answer that does not parse sends the result to review. A word or regex check for fix wording was measured and rejected: it would have sent 18 of the 150 real fixes to review (the node notes list CVEs with no verb, moby's say "Prevent") and would not have caught the two wrong answers, which contain "fix". Of the releases kept, the one that closes the range for an asset is the highest on the asset's own major.minor line, else the lowest above its version (`match.FixFor`); it is stored on the asset as `notes_fix` in the result payload (no SQL migration: the payload is already `jsonb`). An asset on an older line that got a backport is therefore no longer marked affected; an asset whose line has no fix, or where only a newer line was fixed, stays affected; fixes only below it on other lines say nothing of its line, so the result goes to review. Unclear, "not fixed", or a failed check goes to review with the reason. A model call that fails on either question (endpoint down, timeout, error status) gives no result and is not cached: the worker holds the record and tries it again, as for a failed extraction. An answer with no fix is cached only for the release text it was given, and one that did not parse not at all: a page read before the fixing release is asked again once a release naming the CVE appears (the page itself comes from the fetcher's cache for `FETCH_CACHE_TTL`), and one record, which can look up the same asset once per matched product, asks only once. The text's own `fixed_versions` are never used to close an open range: in the stored runs, the model filled them for an open range 10 times; 8 were real fixes of a range it had misread as open ("3.13.2 and below" read as "from 3.13.2"), 1 was a real fix on another product line (CVE-2026-21589, Confluence 8.5.9) and 1 was the affected version itself (CVE-2026-111357). Only CVE-2026-21589 was truly open, too few cases to give a rate.
  - Measured with `go run ./cmd/eval notes` on `eval/notes_rows.json` (153 CVEs named on 18 GitHub releases pages fetched 13 December 2026, labelled by reading each release; one row is 0.65 points). `expect` is now the set of releases that fix the CVE: 23 rows (openssl 16, nginx 7) were relabelled from the highest release to every release whose own notes say it fixes the CVE ("Fixed ... (CVE-…)" in openssl 4.1.1, 4.0.4 and 3.5.10; "with a fix for ... (CVE-…)" in nginx 1.31.x and 1.30.x). Right means the same set; wrong, a release not expected (the answer that can clear an asset); missed, some expected releases left out. Host Ollama, reasoning off, one run each:

    | Run | Right | Wrong | Missed | Review |
    |---|---|---|---|---|
    | `qwen3.5:4b`, `notes-v1` (one release, no line check), old labels | 143 | 2 | n/a | 8 |
    | `qwen3.5:4b`, `notes-v2+fixline-v1`, new labels | 108 | 0 | 0 | 45 |
    | `gemma4:e4b`, `notes-v2+fixline-v1`, new labels | 95 | 0 | 0 | 58 |
    | `gemma4:e4b-it-q4_K_M` (the published tag; compose now runs its -text build), `notes-v3+fixline-v2`, new labels | 134 | 0 | 0 | 19 |
    | `gemma4:e4b-it-q4_K_M`, trial `notes-v4+fixline-v2` (quote the item together with its CVE id), not kept, new labels | 130 | 0 | 0 | 23 |

    The model, the prompts and the labels all changed between the first and last rows, so the middle row is there to separate them. The two old wrong answers (keycloak CVE-2026-7307, "incomplete fix of", and CVE-2026-16102, "bypasses … fix") are gone on both models: on `qwen3.5:4b` the line check stopped them; on `gemma4:e4b` the quote check and an "unclear" did. The cost is review: on `qwen3.5:4b` the line check said "no" to 27 lines, 3 rightly (the keycloak CVEs no release fixes) and 24 real fixes (keycloak 11, geoserver 6, carbon 2, nginx 2, mongodb, moby and valkey 1 each), mostly lines that list the CVE with a description and no verb; on `gemma4:e4b` it said "no" twice, once rightly (keycloak CVE-2026-9099) and once to a real fix (mongodb 7.9.1), and the rest are 31 quotes the guard rejected, 27 keycloak rows the model could not answer and one node row answered "not fixed". The raw answers for those rows showed two causes in our code. The 31 quotes were copied word for word, but began with the release version the prompt puts before each release's notes, and the guard compared them with the notes alone; it now compares with the text the model was shown. The 27 keycloak answers quoted the whole release (the page is one line, so "the sentence" had no edge), ran past the 1024-token cap and were cut mid-JSON; the prompt now asks for the one item, never the whole notes. No quote differed from the page by entities or whitespace. The last row changed the model build too (the GGUF tag compose pulls), so it does not isolate the code change. Its 19 reviews: 12 quotes the guard rightly rejected, 10 of them keycloak and geoserver items quoted without their "[CVE-…]" marker (the description only), the rest a neighbouring item (openssl CVE-2026-124709) or two items spliced (keycloak CVE-2026-96448); 5 keycloak rows still quoted the whole release and were cut; and the line check said "no" twice, once to a real fix (keycloak CVE-2026-110931, whose line ends "incomplete fix of CVE-2026-7307") and once rightly (pgbouncer CVE-2026-6668: the model listed 1.26.1, whose notes only call a new bug "the same class of bug as" it, so without the line check that row would be wrong). The 3 keycloak rows no release fixes were all stopped by the line check. A trial prompt (`notes-v4`) asked for the item "together with the CVE id", to stop the quotes without the marker. Quotes the guard rejected fell from 12 to 7, but rows the model could not answer rose from 5 to 14, all keycloak, so review rose from 19 to 23 with wrong still 0, and the change was reverted to `notes-v3`. The raw answers were dumped afterwards (13 December 2026, same model build, the `notes-v4` line rebuilt from the trial's description since the trial code was not kept, 1024-token cap as in the eval): all 14 keycloak rows the model could not answer came back the same way, none of them "unclear". Each answer quoted the whole 26.8.2 release, in 13 of the 14 starting from its version, ran past the cap and was cut mid-JSON. Under `notes-v3` six of the 9 new ones had quoted only the item's description, short and parseable; asked to include the CVE id, the model copied the one-line keycloak release from its start instead. The cause is the page shape the earlier run found, so the next prompt change for it should be measured on these 14 rows first. The set is uneven: six repositories hold 112 of the 153 rows, and only 3 rows expect no release, so the wrong-release rate is not well measured. Known limit: only the first releases page is read. Not found, or no repository known (every hand-written server asset), the result goes to review with one reason naming the assets. A scanner that confirmed the asset (govulncheck) exempts it.

  - When one side says yes only through an open range and the other says no, the open side decides: after the branch starts are set aside, the open range starts above every closed range, so that "no" is about an older branch (a publisher listing only the lines it has fixed).
  - An open "X and later" next to a closed range that ends above X marks where a branch starts (Atlassian lists one per release), so it is set aside, as `FixFromRanges` already did.
  - When the two sides agree, or one says nothing that compares, that is the answer. When they disagree, a side bounding both ends beats a side with one end open; when both bound both ends, the publisher wins. Otherwise "not known".
  - Kept: a publisher that does not list the asset's branch (it starts above our version, on another major.minor) cannot say "not affected"; build numbers and distribution NEVRA still do not compare.
  Recomputed over the saved extractions of every stored run (no model call), before the open-side rule above was added, "affected" exact rose by 2 to 4 rows per run (dev 32 to 35 of 43, test 16 to 18 of 22) and no row moved away from its label: four "not affected" rows the publisher ranges now clear (CVE-2023-22527, CVE-2021-26855, CVE-2024-21762, CVE-2026-112212), two moved from a wrong "affected" to "not known" (CVE-2023-4966, CVE-2026-15307), CVE-2025-69223 became "affected" with a bump to 3.13.3. No row was sent to review by the new reason: every open range was set aside or did not hold the version. Release notes are off in the eval, so the notes lookup is covered by unit tests only. Cost: "not affected" caps the priority at P4, so a loosely filled publisher range that wrongly ends below our version now hides a CVE; the review reason only covers open ranges.
- **Evidence must name its source.** A quote found in the advisory but labelled `nvd` is rejected and costs a repair call. Effect on pass rates not measured.
- **A version quote must say more than the version.** A quote of a bare version ("2.1"), or of versions and the product name only, is in the source but says neither "affected" nor "fixed", so it backs nothing and the field goes to repair. `quoteSaysMore` removes the field's own versions too (`ValidateExtraction`). The old 12-character minimum refused short ones by length; replacing it changed no verdict on 751 stored quotes, so short bare quotes did not occur there. This rule is not re-measured.
- **Range expressions are parsed in Go** (`match.Expand`), not in Bloblang: it is a pure function with a table test, and it also covers a model that copies an expression into a bound. A strict `>` is left unparsed and reported as "not known".

- **An old CVE in a product we run goes to the standard lane** (it was ignored unless exploited). Alternative: keep ignoring it. That is cheaper, and wins when NVD's bulk re-touches of old records dominate the feed. Cost of the choice: every such re-touch is a model run in the standard lane, unless the record is unchanged since its last triage (the input hash skips those). The 60-record sample has no such record (25 priority / 35 ignored before and after), so the volume on live data is not measured. `connect/streams/enrich_route.yaml`.
- **Three partitions per lane, and a cap on model calls.** Alternative: 12 partitions and no cap. That wins with a model pool behind a load balancer. Partitions can be added later but not removed, so the small number is the reversible one. The other topics keep 12: they are read by Connect, which is not the bottleneck. `dev/topics.sh`, `internal/llm/client.go`.

## What surprised us

- NVD re-touches very old records in bulk: 868 modifications in a 3-hour window, including CVEs first published in 2006. A "last modified" feed is not a "new CVE" feed. This is why the age rule exists.
- The publisher's `version` field sometimes holds a whole expression (`>= 5.0.0, < 5.3.50`, `<= 2.11.0`) rather than a version.
- The recorded sample has no KEV-flagged record, so the KEV lane rules were checked with synthetic records only.
- Thinking models return empty `content` when reasoning is left on (nemotron, qwen): the answer budget is spent in the reasoning field. `LLM_REASONING_EFFORT` exists for this.
- Schema-constrained output gives valid JSON, not true JSON: 100% valid, 34% passing validation for one model.
- A substring check is not a version check: `5.3` is "in" a page that says `5.3.50`.
- Connect's `dedupe` processor and a cursor written by a processor both lose data on a crash: the cursor or the dedupe key is stored before the output is acknowledged. The cursor is now written by an output placed after the broker write (`fan_out_sequential`).
- A `catch` after the cursor read turned a database error into "first run" and would have skipped hours of records. The cursor row is seeded by the first migration instead.
- NVD can list a record a little after the lastModified time it stamps on it. A poll that starts exactly at the cursor would never read that record. Each poll now starts five minutes before the cursor (`NVD_POLL_OVERLAP_SECONDS`), so the next poll reads it. The cost is re-reading the last five minutes on every poll: those records pass enrichment again and the worker skips them because their input hash is unchanged. The earlier guard, ending the window a minute in the past, only covered a delay shorter than that minute.
- `kafka_franz` is deprecated and `redpanda_common` needs an enterprise licence; the plain `redpanda` input and output are the ones to use.
- Bloblang's `range(0, total, size)` drops a final partial step: `range(0, 178, 100)` is `[0]`. The NVD poll fetched one page of two, then saved the cursor past the 78 records it never read. No error, no log line. Found only by running against live NVD with a small page size.
- One record alone takes 5 model calls and 16 s. With all 12 partitions in flight against one Ollama instance, calls queue and a record takes about 150 s. Throughput is the same; latency per record is not. Since then: the lane topics have 3 partitions and `LLM_MAX_CONCURRENCY` (default 1, because Ollama serves one call at a time) bounds the calls in flight per process. Time spent waiting for a slot is outside the call's timeout and is not a breaker failure.
- A result that passed the sink's shape check but broke a table constraint was retried against Postgres forever. The shape check now repeats the table's constraints.
- Ollama's default context is 4096 tokens. A long advisory is cut without an error.
- Docker under colima mounts only the home directory; a bind mount from `/tmp` is an empty directory, with no error.
- The remote repository uses SHA-256 objects, which a default `git init` cannot push to.

## Proposed fixes: a dry run by default

- **Chosen:** for a non-breaking bump the worker attaches a one-line manifest diff to the result (`fix`), shows it on the page and writes it to `fix.proposals`. It reads a checkout mounted read-only (`FIX_MANIFEST_DIR`). Opening a pull request needs `FIX_REPO` and `GITHUB_TOKEN` as well.
- **Alternative:** open the pull request whenever a fix is known.
- **Alternative wins when:** the fix comes from a resolver that also updates the lockfile and runs the tests (Renovate, Dependabot). Then the PR is the product.
- **Why dry-run here:** the version pair comes from a model's reading of an advisory, checked against the text but not against a package registry. Writing to someone's repository on that evidence is an outward action a person should switch on, per repository, with a token that can do nothing else. And "same major" is semver's claim, not a test run.
- **What a real PR needs:** both settings; a fine-grained token with contents and pull-request write on one repository; the manifest on the default branch still pinning the affected version (it is re-read there).
- **Limits:** manifest only, three file types, pins and `^`/`~` only. A scanned asset is fixed in the manifest beside its lockfile under its exact package name; any other asset is looked up by the advisory's name at the top of the checkout. A failure after the branch is created deletes the branch so a later run retries; if the pull request was made but its answer lost, that delete closes it. Only a published result opens one; review and extraction_failed keep the diff. When a pull request was ever opened from the branch, the result links the newest (open, merged or closed, branch deleted or not), so a replayed record keeps the link and a closed one is not reopened.
- **Not verified:** the GitHub calls ran against a stand-in server only.
- **Duplicate proposals, left alone:** a record replayed after its proposal was written but before its result was (a failed produce or a crash between the two) writes the proposal to `fix.proposals` again, keyed by CVE id. Kafka's idempotent producer cannot drop it: the replay is a new write. Nothing reads that topic yet, the copy is the same bump, and applying it twice is a no-op, so it stays as is until a consumer exists. The replayed copy now carries the same pull request URL as the first, so a compacted topic (latest record per CVE) would keep a correct copy: compaction becomes a valid option then, with a tombstone when a re-triage drops the fix.
- **Where:** `internal/fix`, `internal/worker/handler.go` (`Fix`), `cmd/worker/main.go`, `internal/api/web/detail.html`.

## The repository check: three rules, two awaiting the owner's decision

Built as the most cautious version of each. Rule 1 is settled; the others are not.

**1. What "not reachable" does to priority.** Decided: nothing. A scan can be incomplete or out of date, and a remediation deadline can apply whatever the code calls, so when every asset that may be affected was scanned and none calls the vulnerable code, the result keeps its priority and goes to review with a remark that says so. A known-exploited CVE is P1 and published as before. Built first, then dropped: the ceiling one level lower.

| Alternative | Wins when | Cost |
|---|---|---|
| Show the verdict, change nothing | static analysis is not trusted yet | unreachable findings keep paging at P1 |
| Cap at P3 | the scan covers all deployed code and reflection is rare | a missed call path hides a real P1 two levels down |
| Lower the ceiling one level (built first) | the scan covers all deployed code and stays current | a stale or partial scan quietly delays a fix that has a deadline |
| Send to review instead of lowering (chosen) | a person should confirm each "not reachable" | review queue grows with every dependency CVE |

**2. Scanned packages with no vendor (rule "name-only match needs review").** npm and PyPI names carry no publisher, so a package called `server` or `config` matches any CVE whose product is that word. Built: such a match cannot publish on its own; it goes to review, and still alerts at P1.

| Alternative | Wins when | Cost |
|---|---|---|
| Match by ecosystem and package against OSV instead of by name | accuracy matters more than staying offline | package names and versions leave the network; one more dependency to be down. **Built as an addition** (`scan vulns`): an OSV entry lifts the rule; the rule stays where OSV has no entry |
| Require a vendor on every asset (a maintained package-to-vendor table) | the dependency list is short and stable | a table to keep; an unmapped package is silently never matched |
| Leave name matches as they are | the review queue is the scarcer resource | a wrong P1 from a common-word package is possible |

**3. A scanner finding adds the asset to the match.** Built: a govulncheck finding marks the scanned asset affected and supplies the fix version, even when the CVE record's product name matches nothing. The alternative is to treat it as a hint and still require a name match, which loses exactly the CVEs whose records are badly named (the sample's `golang.org/x/text` one is "n/a" in NVD).

**4. OSV as corroboration, not as the matcher.** Built: name matching stays on for everything; an OSV entry for the exact package version makes a match authoritative and adds matches the names miss. OSV having no entry changes nothing.

| Alternative | Wins when | Cost |
|---|---|---|
| OSV only for scanned packages, no name matching for them | the review queue from name-only hits is too long | a package OSV does not cover (or a day OSV is unreachable) is silently unmatched |
| A local OSV mirror (the database is downloadable per ecosystem) | package lists must not leave the network | storage, a sync job, and version matching done here instead of by OSV |
| trivy or grype instead of syft plus OSV | one tool for images end to end is preferred | a second vulnerability database whose verdicts differ from OSV's in places |

**5. Close names: a pattern finds candidates, the model decides.** Built as the owner asked ("a base regex match and let AI be the final decider"), with guards because a wrong yes can raise a priority: the yes must quote text that names the package, it only links (versions are compared in code), and anything unsettled goes to review. A package spelled exactly like the product but with no vendor to compare is asked too. An unclear answer is asked once more. A model "no" drops the package and the CVE stays quiet, as the owner chose; the one exception is a CVE on KEV, which keeps an exact-name package the model rejected and goes to review with that reason first, because a wrong "no" there would hide a P1.

| Alternative | Wins when | Cost |
|---|---|---|
| No model: every close name goes to review | reviewers are cheap and model time is not | the review queue grows with every scoped or suffixed package |
| An alias table kept by hand (the inventory has one for vendor and product names; used for a few publisher names) | the same few pairs recur | someone must notice each new pair |
| Trust the pattern alone | never, for look-alikes such as `request` and `requests` | wrong links published as matches |
| Send every model "no" to review, not only on KEV | a wrong "no" on a non-exploited CVE costs more than the review queue | every rejected name reaches a person; built and replaced by the KEV-only rule |

*Batched, 12 December 2026 (`link-v3`, the owner's decision).* Rules in code settle what the facts already settle: a candidate in another ecosystem than every package a scan tied the CVE to is a "no" (`by: rule`), one OSV settles is a "no" (`by: osv`), and one package reached through two spellings is asked once. The names left, at most 10 per CVE (the owner's number), go to the model in one call; the unclear ones are asked again together in one more call. Names past the cap are dropped unasked and counted (`name_checks_dropped`); before, they were listed as unclear and sent the result to review. A rule "no" is not kept on KEV, as an OSV "no" is not. Measured on `eval/name_pairs.json`, qwen3.5:4b, reasoning off. Each row is its own CVE with one name, so this set cannot show fewer calls; it shows what one name costs in the batch form.

| Prompt | Right | Wrong `yes` | Calls | Tokens in / out | Model seconds |
|---|---|---|---|---|---|
| `link-v2`, one call per name | 8 of 9 | 0 | 10 | 2976 / 321 | 13.1 |
| `link-v3`, one call per CVE | 8 of 9 | 1 | 10 | 3357 / 512 | 19.7 |
| `link-v3` with the package-context check | 8 of 9 | 0 | 11 | 3760 / 528 | 18.5 |
| `link-v3`, a rejected first `yes` to review | 9 of 9 | 0 | 11 | 3760 / 528 | 19.3 |

The wrong `yes` is PyYAML against the package `yaml` (expected unclear; `link-v2` said no): the model quoted "processing untrusted YAML files", which names `yaml` as a word, so the quote guard let it through. A second `link-v3` run gave the same answers and tokens in 18.1 model seconds (temperature 0). With the package-context check (a `yes` quote must name the package with package wording or with a version; measured 12 December 2026 on the merged branch) that first `yes` is rejected and the recheck says `no`: PyYAML is still the one miss, now not a wrong link, but a model `no` goes to review only on KEV, so the name was dropped where review was expected. Since then (the owner's decision, 12 December 2026) a first `yes` the check rejects goes to review, with a reason naming the package, what the check found and the recheck's answer, unless the recheck gives a `yes` whose quote passes every guard: that one links, marked `model_recheck` on the name check and the asset, so the links this rule made can be pulled from the stored results if wrong ones show up. `eval pairs` and `eval score` count these reviews: a handful a run is cheap review, dozens would mean the check is too strict. A short table of PyPI module names (PyYAML `yaml`, Pillow `PIL`, opencv-python `cv2`, scikit-learn `sklearn`, beautifulsoup4 `bs4`) lets "import yaml" name PyYAML; the reviews show which names to add next. Measured after the change: the same answers, now 9 of 9, with 1 review from a rejected first `yes` (PyYAML). Nine draft rows, so this is a sign, not a rate. A 10th row (PyYAML, from CVE-2020-14343 and OSV GHSA-8q59-q68h-6hv4) targets a clean recheck `yes`. Measured 13 December 2026 with it: 10 of 10, no wrong `yes`, 1 review from a rejected first `yes` (PyYAML against `yaml`), 0 linked on recheck, 12 calls, 4173 tokens in, 14.3 model seconds. The model answered the new row `yes` on the first call with a passing quote, so the live run never took the recheck path; only the fake-model test exercises it.

| Alternative | Wins when | Cost |
|---|---|---|
| One call per name (`link-v2`) | few names per CVE, or the batch form keeps losing accuracy | one call per name, two when unclear |
| Require the quote to name the package in a package context (registry, lockfile, "package") | common-word packages (`yaml`, `config`) keep drawing a wrong yes | some right yes answers lose their quote and go to review |
| Ask exact-name packages on a KEV CVE one by one, the rest in a batch | the batch form proves worse only where a wrong answer costs most | two prompt shapes to keep |

**6. Breaking or not: version rules first, release notes read by the model last.** The verdict changes the action (diff, pull request, "needs code changes"), never the priority: how urgent a flaw is does not depend on how hard the fix is.

| Alternative | Wins when | Cost |
|---|---|---|
| Compare the exported API of the two versions for the symbols the repository uses (`golang.org/x/exp/apidiff`, the engine of `gorelease`) | Go services, where it is exact for API changes | not built: about 250 lines (load both versions from the module cache, run apidiff per imported package, intersect with the symbols the repository uses) and a new dependency on an experimental module; it still misses behaviour changes |
| Let the model lower a major bump to "no" when the notes say nothing breaks | many majors are in fact drop-in | one wrong answer opens a pull request that breaks the build |
| Read the changelog file or every release between the two versions | the fixed version is several releases ahead | more fetches and more untrusted text per fix |
| Ask the registry (npm, PyPI) for the repository instead of taking it from OSV | packages whose advisories name no repository | package names go to one more outside service |

- **Where:** `internal/triage/scan.go` (`scanHits`, `withScan`, `nameOnlyMatch`), `internal/triage/decide.go` (`Bounds`), `internal/osv`, `cmd/scan/vulns.go`, `cmd/scan/image.go`, `internal/match/candidates.go` (`Stem`), `internal/triage/link.go` (`linkNames`, `SamePackages`), `internal/match/breaking.go` (`BreakingByRules`), `internal/triage/breaking.go` (`fixVerdicts`, `Breaking`, `combineBreaking`), `connect/streams/enrich_route.yaml` (`scan_hit`, `stem`).

## Several repositories: a graph in Postgres, not a graph database (10 December 2026)

The request was to take many repositories as input and use a "graphify-like system". graphify (github.com/safishamsi/graphify, README read 10 December 2026) turns a codebase into a knowledge graph an assistant queries instead of grepping: typed nodes, typed edges each tagged with how it was established (`EXTRACTED` or `INFERRED`), and questions answered by traversal (`query`, `path`, `affected`). We borrowed that model and none of its code: it is a Python tool for code structure, and our graph is about dependencies and CVEs. Nodes, edges with `by` and `scanned_at`, and three traversals are built in Go (`internal/graph`).

**Chosen: two Postgres tables walked with recursive queries.** Postgres is already here, with roles, migrations and backups. The questions are short walks over a fixed set of edge kinds (at most four hops), plus one transitive walk over `DEPENDS_ON`. One more stateful service would double the operational surface of a system whose whole database is five tables.

Measured on a synthetic graph of 100 repositories with 1,000 packages each (4,974 nodes, 305,111 edges; Postgres 16 in a container on a laptop; slowest of five runs):

| Step | Time |
|---|---|
| Build nodes and edges in Go | 0.8 s |
| Load (delete and COPY, one transaction) | 4.8 s |
| Blast radius of a CVE in a package all 100 repositories hold | 9 ms |
| Blast radius of a CVE in a package 11 repositories hold | 2 ms |
| Open CVEs of one repository (1,000 packages) | 22 ms |
| Everything that depends on a package, any lockfile (4,644 dependents) | 277 ms |
| The same, one lockfile (981 dependents) | 32 ms |

The first version of the dependents query kept one row per (package, parent, depth) and took 1.1 s: it expanded a package again at every depth it appeared. It now keeps a visited set (one row per package), so shared dependencies and cycles cost nothing extra.

**When this flips to a graph database:** when the questions stop being short walks. Unbounded path questions ("every path from this service to any internet-facing one"), graph algorithms (centrality, communities), or tens of millions of edges with deep traversals per request are where recursive SQL becomes slow to run and hard to write. A graph that many teams explore by hand is another reason. None of that is asked for here.

**What fails first, in order:**

1. `scan load` replaces each source's rows in its own transaction (`graph.Store.Load`, since commit 7e87548), so a source's old rows are kept only until its own commit. The 4.8 s above was measured before that change, as one transaction over the whole graph; the per-source load was not re-timed. What is left is the load's last step: one transaction over the whole graph that drops the sources no longer configured and the nodes no edge touches, and replaces the lookup keys. Next step: load only the sources a run rescanned (today `scan all` carries the others forward and they are loaded again).
2. `scan all` keeps each clone between runs and fetches only the new commit (`clone` in `cmd/scan/all.go`, commit 7e87548), but still re-scans every source on every run. Next step: skip a source whose commit has not changed.
3. The workers hold the whole inventory in memory (a few hundred bytes per package: fine at 100,000 packages, wasteful at millions). They rebuild it after each `scan load` with no restart (`worker.Reloading`, commit 2c698f1), at the next poll batch. Next step: match in the database, as Connect now does.
4. One `AFFECTS` edge per CVE and package version: OSV data for 100,000 packages is the largest part of the graph.

### Graph rules (decided 12 December 2026)

- **The config is the list of sources.** `scan load` deletes the rows of every source its `scan.json` does not list. Objection: a hand-cut `scan.json` wipes the sources it leaves out. Verdict: kept; `scan all` always writes the whole config, so the only way to get a short file is to cut it by hand, and the README says not to.
- **Rescanning a subset carries the rest forward.** `scan all -only a,b` scans those sources; the others keep their last snapshot (not marked stale), with owner and service taken from the config, as a failed source's is. Objection: a carried snapshot can be old and is not marked as such. Verdict: kept; every snapshot has `scanned_at`, and a source left out with no snapshot is listed empty and stale.
- **`go mod graph` uses the network by default; `-offline` skips it.** The existing `-offline` (OSV) now covers it too, since both send package names out. Objection: someone who set `OSV_OFFLINE=1` only to keep names from OSV now also loses the Go pairs. Verdict: kept; the run prints that the step was skipped.
- **The load counter is read once per poll batch** (`kafka.Consumer.BeforeBatch`), between polls, when no record is in flight. A load takes effect at the next batch, and one batch never mixes two inventories. Objection: a batch can be up to 24 records of model time, so a load can wait minutes. Verdict: kept; the inventory changes per scan run, not per minute.
- **Cached model answers survive a reload and are reused.** Every pipeline the worker builds shares one cache of "same package?" and "breaking change?" answers. Objection: an answer given before a load could be stale after it. Verdict: kept; neither answer depends on the graph (one reads the advisory, the other the release notes of a fixed version). A first version stamped each answer with the load counter and asked again after every load; dropped, since that cost one model call per pair per load for nothing. The caches stay unbounded, as before: one entry per pair ever asked, until the worker restarts.

### Connect: a keyed lookup instead of the whole inventory per record

`enrich_route` used to read the inventory file and walk every asset for every CVE record. It now sends the record's vendor, product and stem names to one indexed query against `inventory_keys`. Measured with the two versions of the mapping on a file of NVD-shaped records (file input, output dropped, Connect 4.122.0 in a container; rate taken from the difference between a short and a long file, so start-up time is excluded; a one-off run in commit 0fe2e0a: the harness was not committed, so it cannot be re-run from the repository):

| Packages in the inventory | Before (file walked per record) | After (keyed lookup) |
|---|---|---|
| 10,000 | 78 records/s | about 8,800 records/s |
| 100,000 | 7 records/s | about 8,800 records/s |

Both versions gave the same hits on the same records. The cost: Connect's pre-filter now needs Postgres (it already did for the KEV cache and the cursor). A lookup that fails, or keys that were never loaded, make the record wait and retry; answering "not ours" would have dropped it silently. The next limits are the EPSS call (one HTTP request per record that reaches it) and the model, long before this query.

### Decisions for the owner

1. **Where the graph lives.** (a) Postgres tables, as built. (b) A graph database (Neo4j, Memgraph): better for open-ended exploration, one more service to run and secure. (c) In memory in the worker from `scan.json`: no database, but nothing else can query it.
2. **When repositories are scanned.** (a) On demand (`make repo-graph`), as built. (b) On a schedule (cron or CI, nightly): simple, up to a day late. (c) On push, by webhook: fresh, but needs an endpoint reachable from the git host and a queue; a natural fit for a Redpanda topic of "repository changed" events.
3. **May the call-path scan run on repositories nobody here has read?** (a) No: off by default for `git` sources, as built. (b) Yes, with the hardened environment only. (c) Yes, but only inside a throwaway container with no credentials. The scan never runs the code, but the go command acts on what `go.mod` says and downloads its dependencies.
4. **Which role loads the graph.** `connect_rw` does (the one role that writes data). A dedicated `graph_rw` role with rights on the three tables only would be tighter; it means one more password to manage.

## Schema changes: a migration tool (decided 10 December 2026)

- **Chosen:** goose, as a Go library inside a one-shot `migrate` binary; versioned SQL files in `db/migrations`; a `migrator` role that owns the schema.
- **Before:** one SQL file run by Postgres on the first start of an empty volume. Any later schema change needed the volume wiped.
- **Alternatives:** leave it (fine for a demo, the first thing to break in real use); numbered SQL files applied by a shell loop with a version table (no dependency, about 40 lines, but no rollback, locking or status); the goose CLI in its own container (there is no official image, so it means a third-party image or a download at start).
- **Cost:** one Go dependency and three small indirect ones; one more role and password; a superuser one-shot (`db-roles`) on every start, because roles and passwords belong to the cluster and cannot live in a versioned file.
- **Checked:** a volume built by the old first-start script was adopted with its five rows, history and cursor intact; a second start applied nothing; a throwaway second migration was applied and rolled back; the three service roles were refused every create, alter, drop and (for the read-only two) write.
- **Not solved:** migrations run while the services are stopped. Rolling one service at a time needs every migration to work with the previous code version, which nothing here enforces.
- **Where:** `db/migrations`, `db/roles.sh`, `cmd/migrate`, the `db-roles` and `migrate` services in `docker-compose.yml`.

## The version the sink guards on (decided 12 December 2026)

- **Problem (found by the KEV drill):** the version was the record's offset in `cve.raw`. Delete the Redpanda volume and keep Postgres, and offsets start again at 0: every new result is lower than the stored one, the guard drops it, and nothing logs it. The table freezes silently.
- **Chosen:** the time Redpanda appended the record to `cve.raw`, in milliseconds (`@kafka_timestamp_ms` in `enrich_route`; the topic is created with `message.timestamp.type=LogAppendTime`). It is still a property of the `cve.raw` record, as the offset was, so re-reading the topic gives the same versions; unlike the offset it keeps growing when the topic is created again. Every way back into the pipeline through `cve.raw` (the NVD poll, the KEV refetch of a CVE with no stored record, the offline sample, a drill's `rpk produce`) writes a new record, so it gets a newer version even when the NVD record itself did not change. The one way in that skips `cve.raw` is the KEV re-triage of a stored row: `retriage` sends the stored record to `cve.priority` with its stored version, the input hash changes with the KEV flag so the worker does not skip it, and the `<=` guard writes a result with an equal version (`TestSinkUpsertVersionGuard`). The column stays `bigint`; a row that still holds an old offset is lower than any new version, so the first new result replaces it, with no migration.
- **Rejected: NVD's `lastModified`.** Survives a reset, but a KEV refetch returns the same record with the same `lastModified`, and a scan or inventory change re-triages with no NVD change at all. Ties would pass the `<=` guard, so the newest result still wins in order, but so would a replayed old result with the same `lastModified`, which is what the guard is there to stop. It is also NVD's clock, and the offline sample carries dates from whenever it was recorded.
- **Rejected: `now()` in `enrich_route`.** Survives a reset and orders re-triages, but it stamps when the record was routed, not when it was written: replaying `cve.raw` (a new consumer group, a reset offset) would give old records new versions.
- **Rejected: `lastModified` first, then the routing time.** Two values to order by: a second column or a packed number, so a migration, for a case (NVD serving an older record after a newer one) nothing here has seen.
- **Clocks:** with LogAppendTime the broker's clock decides, whichever producer wrote the record; workers stamp nothing. In compose every container shares the colima VM's clock. What breaks it: the broker's clock stepping back (an NTP correction, or a reset that moves the topic to a broker whose clock is behind). A record written in that window gets a lower version than a stored one, and its result is skipped, now with a log line. A topic created before this change keeps CreateTime (the producer's clock, which in compose is the same VM clock); `rpk topic alter-config cve.raw --set message.timestamp.type=LogAppendTime` switches it.
- **A skipped write is logged.** The upsert moved from the sink's output into a `sql_raw` processor whose statement also returns whether it wrote and the version stored before it (one statement, so a concurrent write cannot make it lie). A skip logs a WARN, `skipped stale result for <CVE>: stored version <ms> (<UTC time>) is newer than this result's version <ms> (<UTC time>)`, visible in `docker-compose logs connect`, and counts `triage_results_skipped` on Connect's `/metrics`. A Postgres outage is still retried without end (`retry` with `max_elapsed_time: 0s`) and never dead-lettered.
- **Tested:** `internal/store` (`TestSinkUpsertVersionGuard`, with `TEST_DSN`) runs the statement from the YAML: a stale write reports `written=false` and the stored version, an equal one reports written. `connect test` has no database, so `sink_results_test.yaml` mocks `sql_raw` with that answer and shows a skipped result takes the log branch and a written one does not.
- **Measured (12 December 2026, compose with `qwen3.5:4b`):** the drill CVE was triaged at version 1797133587708 (offset 0). After the Redpanda volume was deleted and Postgres kept, the topic came back with LogAppendTime and the changed record landed at offset 0 again, version 1797133687161; the row moved to it in 62 s. A result with version 1797133687160 sent to `triage.results` left the row alone, logged the WARN line and set `triage_results_skipped` to 1.

## Re-triage after an inventory or prompt change (decided 13 December 2026)

- **Problem:** the worker skips a CVE whose input hash and prompt version match the stored row, and it compares only when the CVE arrives again. A new inventory or a prompt-version bump leaves stored rows stale until NVD touches the CVE.
- **Chosen: two manual tools on one Connect config** (`connect/tools/resend.yaml`). `make reroute` (after an inventory change) and `make retriage-all` (after a prompt bump) send every stored CVE to `cve.standard` as it was stored; the worker's own skip decides which ones cost a model call, since it alone knows its mode's prompt version and the inventory it has loaded. The stored record is sent unchanged, reason included, because the reason is part of the input hash. `make reroute` also sends every CVE with no stored row back to `cve.raw`, so routing sees the new `inventory_keys`. A KEV rerun needs neither tool: only the results sink sets the `kev` column, from the stored result, so until that result lands `retriage` sends the record again on the NVD fetch's backoff, for one round (5 sends over 15 h), then stops: each send is a model run. `make drill-status` lists the CVEs on the KEV list whose stored result says `signals.kev` false, including rows an older `retriage` flagged when it sent them; `make retriage-all` re-runs those.
- **Both are manual.** Nothing runs them at start or on a schedule. Objection: an operator forgets after an inventory change, and the board shows stale "do we run it?" answers. Verdict: kept; an automatic run at start would put a CPU-bound backlog on every restart, and the next arrival of a CVE re-triages it anyway. Would change it: inventory changes frequent enough that a manual step is forgotten; then the graph load triggers `make reroute`.
- **Costs:** every stored CVE is one skip check in the worker even when nothing changed. `make reroute` rewrites every unstored CVE into `cve.raw` (compaction keeps one per CVE), and routing asks EPSS for the recent ones. Stored CVEs go to the standard lane, so a CVE an inventory change makes P1 waits behind standard work, not ahead of live priority work. A stored CVE no longer in `cve.raw` is not sent.

## Where a manifest sits (decided 12 December 2026)

Found by the demo on Redpanda's repositories: Connect's `internal/rpcplugin/testdata/catshout/go.mod` was listed as 47 held packages, and CVE-2026-59822 (litellm, on KEV) was P1 because `internal/agent/template/uv.lock` pins it, a starter project Connect never runs.

- **Test fixtures are left out of the inventory.** `testdata` is skipped for every ecosystem, like `vendor` and `node_modules`; a `go.mod` under a `.` or `_` directory is skipped too, the go command's rule (`go help packages`). Objection: a test that builds the fixture does run it, in CI. Verdict: kept; CI is not the product, and the brief ranks tests lowest. The `.` and `_` part is Go's alone: `.github/actions/<name>/package-lock.json` is code CI runs, and npm has no such rule.
- **Template code is capped at P2** (decided by the owner: "below code the product runs, but above tests"). Both P1 signals, KEV and a call path, are about code we run, so template code gets the highest priority the rules give without one; exploited, it is exactly P2. Test fixtures are not in the inventory, so P4; test folders are P3 (below). Objection: the cap is one level, not a scale. Verdict: kept; it uses only levels the rules already have.
- **What counts as template code:** a manifest under a directory named `template(s)`, `example(s)`, `scaffold(s)` or `sample(s)`, any case. A manifest marks a project root, so one there is a project to copy, not a package of the product. Objection: a product package directory named `template` exists (a template engine). Verdict: kept; the rule looks at where the manifest is, and such a package has no manifest of its own. Exact names only, so `internal/templating` is product code.
- **Dev dependencies are capped at P2, like templates, not ranked as tests** (decided by the owner, 13 December 2026: "they're two different risks, and treating them the same would hide real problems"). A frontend's bundler, and libraries it bundles into the shipped JavaScript, are often listed under `devDependencies`, so "dev" code can reach users' browsers; and dev tools run in CI, next to the deploy tokens and the release build. Neither runs in the product, so no P1; both reach users or the release, so P2, as templates. Exploited: exactly P2. The rationale says "Dev dependency (<manifest>): not in the runtime, runs in CI and the frontend build". Objection: a dev-only test library is closer to test code than to a bundler. Verdict: kept; the manifest does not say which dev package ends up in the bundle, and P2 errs on the side that is not hidden.
- **Which manifests can say dev:** `package-lock.json` (`"dev": true`; `devOptional` is also an optional runtime need, so product), `composer.lock` (`packages-dev`), `Pipfile.lock` (`develop`) and `poetry.lock` (Poetry 2's `groups` without `main`, or `category = "dev"` before Poetry 1.5; Poetry 1.5 to 1.8 write neither, so product). `go.mod`, `requirements.txt`, `uv.lock`, `bun.lock`, `yarn.lock` and SBOMs cannot, so their packages stay product code. `uv.lock` and `bun.lock` name the project's dev dependencies but mark no package dev: that needs a walk of their dependency pairs from the dev roots, keeping a package dev only if no runtime root reaches it; `yarn.lock` needs `package.json` beside it as well. Console's frontend has only `bun.lock` and `yarn.lock`, so on Redpanda's repositories no package is dev yet. One asset per install: when two lockfiles in a directory, or two install paths in one lockfile, list the same version, it is dev only if every copy is.
- **Test folders are capped at P3.** A manifest under a directory named `tests`, `test`, `fixtures`, `__tests__` or `spec`, any case, exact names only (the template rule's shape). The code there runs only in the test suite: the reason `testdata` is skipped, for folders with other names. `test` is included though the owner named the plural: it is the default of mocha and Maven (`src/test`). They stay in the inventory (an exploited package there is still worth a fix) one level below templates and dev, P3, and P3 when exploited; P4 is for what we do not hold. Objection: `spec/` can hold an API specification with its own project. Verdict: kept; a manifest there is rare, and P3 still lists it.
- **One class per CVE.** Each asset gets one class: a test folder in its path first, then a template directory, then its manifest's dev flag, else product (an image, or an asset declared by hand, is product unless marked dev). A CVE takes the most urgent class among the assets it may affect: product, then template and dev (both P2), then test. The rationale names each class that applied and its manifests. On Redpanda's repositories (`scan inventory`, 13 December 2026): connect 1701 product and 58 template (`internal/agent/template/uv.lock`), console 1573 product, rpk 189 product; no test-folder manifests outside `testdata`, no dev packages, so no OSV or KEV hit there changes its bound with this change. `seed/sample-repo` has one dev package (`@types/node` in `web/package-lock.json`).

## What would fail first in production

1. **The model endpoint.** One Ollama instance, seconds per call. Multi mode makes up to eight core calls per CVE at the default `MAX_REPAIRS=2` (route, extract plus two repairs, decide, second extraction plus two repairs; `internal/triage/pipeline.go`, `Run`), and on top of them: up to two name checks for close package names (`link`, one call and one recheck; `SamePackages`), one release-notes call per repository whose version only an open-ended range holds plus one line check per release it names (`notes`, `fixline`; `FixFromNotes`), and one breaking-change call per distinct version step of the affected assets, which has no cap (`breaking`; `fixVerdicts`); more when the second extraction fails and is tried again (`VERIFY_RETRY_MAX`). A CVE that pins many assets at many versions costs the most. A bulk NVD update inside the age window fills the priority lane faster than it drains. Lag grows; nothing is lost. First fix: more workers against a model pool, and a lane-specific deployment so priority is not behind standard.
2. **NVD rate limits.** 5 requests per 30 s without a key. A long outage is caught up in windows of at most 24 hours, each narrowed to one page of new records (2,000) so a poll holds one page of new records plus the five-minute overlap, not a whole day of a bulk re-touch; each halving costs one more count request.
3. **Inventory matching by name.** Normalised vendor and product strings (now rows in `inventory_keys`). A product the publisher names differently is missed in Connect and never reaches the model. This is a silent miss, the worst kind here. A different vendor name alone no longer loses the match in the worker (the product name decides when no vendor agrees); the cost is that a generic product name can match another vendor's product.
4. **Version comparison.** Dotted numbers only. Maven qualifiers, dates and build tags compare as "not known", which pushes results to review rather than to a wrong answer.
5. **Advisory fetching.** Pages behind JavaScript, logins or bot protection return nothing; the model then reads only the NVD description, and the "no advisory page was read" check sends the result to a second extraction (multi) or review (single).
6. **The alert path.** Result and alert are two produces, not one transaction. If the alert write fails after the result was written and stored, the replay is skipped as unchanged and the alert is never sent.
7. **Re-triage of ignored KEV entries.** A recent KEV entry whose record is rejected or has no description gets no triage row and is refetched from NVD every KEV run until it is 14 days old.
8. **Prompt size.** Ollama's default context without a GPU is 4096 tokens, and Ollama refuses a longer prompt with status 400, which dead-letters the record (3 of 5 on a host left at 4096). Compose sets `OLLAMA_CONTEXT_LENGTH=8192` for the bundled server, and on an Ollama endpoint the worker refuses to start when the server runs the model with less context than `LLM_MIN_CONTEXT` (compose: that same 8192). A server that is not Ollama is not checked (`LLM_MIN_CONTEXT=0`) and needs its own setting.

## Found by the failure drills (10 December 2026)

Run on the compose stack with the workers pointed at the host's Ollama. The drill table is in the README.

- **A database outage dead-lettered healthy records.** The worker reads Postgres at the start of each record. With Postgres stopped, a new record failed three quick retries and went to `triage.dlq` (dead letters 6 to 8 in 20 s). The worker now waits for the database the way it waits for the model (`cmd/worker/main.go`, the consumer's `Gate` and `Down`).
- **A 403 from the model endpoint dead-lettered every record.** A proxy that refused the request (Ollama rejects an unknown `Host` header with 403) was classed as a bad request: six records dead-lettered within seconds. 401 and 403 now count as the endpoint being down (`internal/llm/client.go`, `classify`).
- **`docker-compose up --build` could fail.** Three services built the same image tag at once: `image "uc1-cvetriage:local": already exists`. Only `migrate` builds it now, and every Go service depends on it.
- **Dead letters from the results sink had no reason.** They now carry `dlq-error`, like the worker's.
- **There was no way to replay the dead-letter topic.** `make replay-dlq` copies each record back to the topic named in its `dlq-topic` header.
- **Enrichment handles about 10 CVEs a second.** That is the EPSS rate limit: a recent CVE with no inventory product hit needs one EPSS request. Three 2,600-record windows in a row left a backlog of 7,500 that drained at 10 a second with Connect at 3% CPU. Normal volume (about 2,600 changed records in 21 hours) is far below that; a long catch-up is not. Batching ids into one EPSS request removes the limit.
- **A vendor name alone fills the standard lane.** Of the first 2,245 live records, 487 went to `cve.standard`: 455 because the vendor is one we buy from, and 401 of those were Microsoft (the monthly patch batch, published the day before). 32 were old CVEs with a product hit (the "product hit wins" rule) and 6 had no product data and CVSS 7 or more. 59 went to `cve.priority`. At the measured 20 to 70 s a CVE on one local model, that one day of standard-lane records is several hours of model time. The priority lane is not held up by it (separate worker and consumer group), but in compose both workers share one model.
- **A long prompt is refused, not cut.** With `OLLAMA_CONTEXT_LENGTH=8192`, two advisory pages at 12,000 characters each plus a repair round made a prompt the bundled Ollama rejected with status 400, and the record was dead-lettered (`CVE-2026-104883` in the demo run). The worker now caps advisory text at 7,300 characters a page (`FETCH_MAX_CHARS`, derived from the 8k context in `docker-compose.yml`). The worker still has no token count of its own, so a different model or context size needs the cap re-chosen.
- **Decided after that measurement: a vendor hit needs a signal.** A CVE from a vendor we buy from that names no product of ours is triaged only at CVSS 7.0 or more (`CVSS_STANDARD`); exploited or EPSS 0.1 or more (`EPSS_PRIORITY`) already sent it to priority. The rest go to `cve.ignored` with `ignored_reason: vendor_only_no_signal`, so they can be found and replayed. Measured on a later 26-hour live window (2,000 records, 10 December 2026, the day after Microsoft's monthly batch): 283 vendor-only records, of which 168 still went to standard, 4 to priority, 77 were ignored by the new rule and 34 were already ignored as old. The standard lane fell from 314 to 237 records, about a quarter, not the order of magnitude the rule might suggest: most of a patch batch scores 7 or higher (106 of 184 Microsoft records stayed). What the rule costs: a medium-severity flaw in a product whose name the inventory spells differently from the publisher is no longer read by the model.
- **Every KEV poll re-emits the whole KEV list:** on every Connect start and then every `KEV_POLL_INTERVAL` (default 1 h), with no dedupe by design (`connect/streams/ingest_kev.yaml`: a missed run heals on the next). Measured: 1,815 events and 1,815 lookups each time (`kev.events` reached 12,706 after seven restarts). Harmless, compacted, and not free.
- **Cost per CVE with advisory pages** was 3 to 6 model calls and 6 to 71 s on the host model, with four calls in flight against a server that answers one at a time. Rejected answers ("invalid_fields") were common; the repair loop absorbed them.

## Not verified

- **Label quality.** No CVE has a human-checked answer. The drills check that results flow and survive failures, not that P2 versus P3 is right.
- **The drills on the bundled CPU model.** They ran against the host's Ollama (4,096-token context, the host default), reached through a TCP proxy. The bundled path was started and timed in the Docker phase, not drilled.
- **A crash in the middle of the write to `cve.raw`.** The drill covered "written, cursor not saved" (deterministic, by stopping Postgres first) and "killed after both". A kill between two records of one window was not hit.
- **Redpanda down for a long time.** It was restarted (seconds), not held down.
- **More than one worker per lane, and a rebalance while records are in flight.**
- **A hosted model endpoint** (needs a key), TLS and SASL to the broker.
- **`docker compose` (the plugin) and Docker Desktop.** Only `docker-compose` 5.8.1 on colima.
