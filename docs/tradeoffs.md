# Tradeoffs: raw material

Notes for the write-up, not the write-up. Facts only. "Measured" means it was run; everything else is reasoning.

## 1. Who writes the sink: Connect or the service

- **Chosen:** Connect. The worker only produces to `triage.results` (compacted, keyed by CVE). `sink_results` upserts into Postgres; `sink_alerts` posts the webhook.
- **Alternative:** the worker writes Postgres itself, in the same step as the triage.
- **Alternative wins when:** the write must be transactional with other state the service owns, or a reader needs to see the row the moment the worker finishes.
- **Cost of the choice:** the table trails the topic. Two things read that table in the worker and inherit the lag: skip-if-unchanged and the "was it already P1" check. Both fail in the safe direction (an extra model call, a repeated alert).
- **Where:** `connect/streams/sink_results.yaml` (version guard `WHERE triage.version <= EXCLUDED.version`), `internal/worker/handler.go` (`outputs`), `internal/store/queries.go` (`Prior`). The worker's database role is read-only (`worker_ro`, granted in `db/migrations/0001_init.sql`).

## 2. One topic with a label, or a topic per label

- **Chosen:** a topic per lane on the way in (`cve.priority`, `cve.standard`, `cve.ignored`), one topic with a status field on the way out (`triage.results`), plus `triage.alerts` and `triage.dlq`.
- **Alternative:** one `cve.enriched` topic with a `lane` field; consumers filter.
- **Alternative wins when:** labels change often or there are many of them; a new label is then a value, not a topic, an ACL and a consumer group.
- **Why split the input:** lanes differ in who consumes them and how fast. The worker subscribes to priority and standard; nothing subscribes to ignored (it is an audit trail), so ignored records cost no consumer work at all. Lag is per topic, so "priority is behind" is one number.
- **Why not split the output:** every result has the same schema and the same sink. Status and priority are columns.
- **Each lane has its own worker:** `worker-priority` and `worker-standard` are two deployments of one binary with separate consumer groups, so a backlog in standard does not delay priority. With the bundled CPU model they still share one model server, which serves one call at a time.
- **Where:** `connect/streams/enrich_route.yaml` (output `switch`), worker topics in `internal/config`.

## 3. One model call or several steps

- **Chosen:** up to four kinds of call per CVE: route (class), extract (facts with quotes; up to 2 repairs), decide (priority and rationale), and a second extraction only for middling confidence.
- **Alternative:** one prompt that returns class, facts and priority together.
- **Alternative wins when:** the model is large enough to hold the whole task, or latency per record matters more than cost per record. Fewer calls also means fewer places for an outage to land.
- **What the steps buy:** route can stop early (hobby project or unknown, not ours, not exploited) before the two expensive calls. Extraction is validated by code before anything depends on it. Decide never sees advisory text, only validated facts, so text from a third-party page cannot argue for a priority.
- **Measured:** see "Model choice, measured" below.
- **Where:** `internal/triage/pipeline.go` (`Run`), `route.go`, `extract.go`, `decide.go`, `verify.go`.

## 4. Worker on a topic, or a service called directly

- **Chosen:** the worker consumes topics. Connect never calls it.
- **Alternative:** Connect calls the model service over HTTP inside a `branch`.
- **Alternative wins when:** the step is one fast call and the pipeline should stay a single config file with no second deployable.
- **Why not here:** a triage takes seconds to a minute and several calls. Inside a `branch` that time holds up the Connect pipeline, and retries, repair and confidence branching would have to be written in Bloblang. On a topic, a model outage becomes consumer lag: the breaker closes a gate, the consumer stops polling, nothing is failed or dead-lettered, and work resumes from the committed offset.
- **Cost:** one more service to run, and results are asynchronous.
- **Where:** `internal/kafka/consumer.go` (`Gate`, `Down`), `internal/llm/breaker.go`, `cmd/worker/main.go`.

## 5. Retry invalid output in the service, or dead-letter it

- **Chosen:** both, split by cause. Invalid model output is repaired in the service (the failed checks are sent back, at most `MaxRepairs` times) and, if still unusable, becomes a normal result with status `extraction_failed` and a rule-based priority. A failed dependency is retried with backoff. Only a record that cannot be parsed, or one that keeps failing while its dependencies are up, goes to `triage.dlq`.
- **Alternative:** dead-letter on the first invalid answer and reprocess later.
- **Alternative wins when:** invalid output is rare and a person or a bigger model handles the dead-letter topic. It keeps the hot path to one call.
- **Why not here:** small local models fail validation often (see the numbers above). A dead-letter topic that takes a third of the traffic is a second pipeline. And a CVE that is exploited and in the inventory must produce a P1 even when extraction fails; a dead-lettered record produces nothing.
- **Where:** `internal/triage/extract.go` (repair loop), `validate.go`, `decide.go` (`FallbackPriority`), `internal/kafka/consumer.go` and `dlq.go`.

## 6. Cost control: filter in Connect, batch, or gate on confidence

- **Chosen:** filter in Connect first, then confidence gating in the worker. No batching of model calls.
- **Filter (measured on the recorded sample):** 60 records in, 25 to the priority lane, 35 ignored, 0 standard. The model never sees the 35. Lanes are fixed rules: rejected or empty, older than `MAX_AGE_DAYS` and not exploited, product in inventory, KEV plus a vendor or missing product data, EPSS, then CVSS 7 or more for a vendor match or missing product data.
- **EPSS is now itself gated:** the lookup runs only when the lane still depends on it (measured: 5 of 11 synthetic cases made the call; by rule, none of the 25 sample records with a product hit do).
- **Skip-if-unchanged:** a record whose input hash and prompt version match the stored result makes no model call.
- **Confidence gating:** the second extraction runs only between the review and publish thresholds (0.5 to 0.8). Below, a person looks; above, it is published.
- **Alternative, batching:** several CVEs per prompt. Wins with a hosted model billed per request or with a large context. Not used: one bad item spoils the whole answer, quote validation per item gets harder, and a 4096-token default context (Ollama) does not hold several advisories.
- **Alternative, gate everything on confidence:** run a cheap model on all records and escalate. Wins when the feed cannot be filtered by rules. Here the inventory is a better filter than any model and costs nothing.
- **Where:** `connect/streams/enrich_route.yaml`, `internal/triage/confidence.go` (`Score`, `Branch`), `pipeline.go` (`Prior` check).

## Model choice, measured

Default: `qwen3.5:4b` with thinking off (`LLM_REASONING_EFFORT=none`). Both are the config defaults; either can be changed by env var.

Same 16 CVEs from the recorded sample, Ollama on the host (Apple silicon, not in Docker), temperature 0, thinking off, one record at a time, phase 4 code.

| Model | Calls | Valid JSON | Passed validation | Repairs | Mean s/call | p95 s/call | Outcome (16 CVEs) |
|---|---|---|---|---|---|---|---|
| `qwen3.5:4b` | 63 | 100% | 71% | 15 | 3.3 | 7.9 | 15 published, 1 extraction failed |
| `nemotron-3-nano:4b` | 105 | 100% | 34% | 47 | 3.9 | 7.3 | 12 published, 4 review |
| `gemma4:e2b` | 86 | 69% | 31% | 40 | 1.9 | 4.2 | 4 published, 5 review, 7 extraction failed |

- With thinking left on, nemotron returned empty content and qwen returned no valid JSON at all.
- Not measured: whether the published answers are correct. The labelled set for that, `eval/labels.json` (20 CVEs), exists as a draft awaiting the owner's review; no score against it is reported here. "Published" here means "passed every check", not "right".
- The stricter evidence check added in phase 5 was not re-benchmarked.

## Smaller choices made in this phase

- **Alert only when a CVE becomes P1.** The pipeline reads the stored priority (one query that replaced the unchanged-check query, so no extra round trip) and the handler skips the alert when it was already P1. Cost: the stored priority trails the topic, so two triages in quick succession can both alert; a P1 that goes to P2 and back alerts again; a result that moves from review to published at P1 does not alert a second time.
- **Publisher ranges confirm, never clear.** When the advisory gave no range, the publisher's structured ranges can turn "unknown" into "affected". They are not allowed to produce "not affected", because that verdict caps the priority at P4 and publisher range data is loosely filled.
- **Evidence must name its source.** A quote found in the advisory but labelled `nvd` is rejected and costs a repair call. Effect on pass rates not measured.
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
- **Limits:** manifest only, three file types, pins and `^`/`~` only. A scanned asset is fixed in the manifest beside its lockfile under its exact package name; any other asset is looked up by the advisory's name at the top of the checkout. A failure after the branch is created leaves a branch with no pull request, and later runs skip it.
- **Not verified:** the GitHub calls ran against a stand-in server only.
- **Where:** `internal/fix`, `internal/worker/handler.go` (`Fix`), `cmd/worker/main.go`, `internal/api/web/detail.html`.

## The repository check: three rules awaiting the owner's decision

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

**5. Close names: a pattern finds candidates, the model decides.** Built as the owner asked ("a base regex match and let AI be the final decider"), with guards because a wrong yes can raise a priority: the yes must quote text that names the package, it only links (versions are compared in code), and anything unsettled goes to review.

| Alternative | Wins when | Cost |
|---|---|---|
| No model: every close name goes to review | reviewers are cheap and model time is not | the review queue grows with every scoped or suffixed package |
| An alias table kept by hand (the inventory already has one for vendors) | the same few pairs recur | someone must notice each new pair |
| Trust the pattern alone | never, for look-alikes such as `request` and `requests` | wrong links published as matches |
| Also ask about packages spelled exactly like the product | name-only review is too noisy | a model call per exact match; today those stay under the name-only rule |

**6. Breaking or not: version rules first, release notes read by the model last.** The verdict changes the action (diff, pull request, "needs code changes"), never the priority: how urgent a flaw is does not depend on how hard the fix is.

| Alternative | Wins when | Cost |
|---|---|---|
| Compare the exported API of the two versions for the symbols the repository uses (`golang.org/x/exp/apidiff`, the engine of `gorelease`) | Go services, where it is exact for API changes | not built: about 250 lines (load both versions from the module cache, run apidiff per imported package, intersect with the symbols the repository uses) and a new dependency on an experimental module; it still misses behaviour changes |
| Let the model lower a major bump to "no" when the notes say nothing breaks | many majors are in fact drop-in | one wrong answer opens a pull request that breaks the build |
| Read the changelog file or every release between the two versions | the fixed version is several releases ahead | more fetches and more untrusted text per fix |
| Ask the registry (npm, PyPI) for the repository instead of taking it from OSV | packages whose advisories name no repository | package names go to one more outside service |

- **Where:** `internal/triage/scan.go` (`scanHits`, `withScan`, `nameOnlyMatch`), `internal/triage/decide.go` (`Bounds`), `internal/osv`, `cmd/scan/vulns.go`, `cmd/scan/image.go`, `internal/match/candidates.go` (`Stem`), `internal/triage/link.go` (`linkNames`, `SamePackage`), `internal/match/breaking.go` (`BreakingByRules`), `internal/triage/breaking.go` (`fixVerdicts`, `Breaking`, `combineBreaking`), `connect/streams/enrich_route.yaml` (`scan_hit`, `stem`).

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

1. `scan load` replaces the whole graph in one transaction: 5 s at 300,000 edges, so minutes at tens of millions, with the old rows kept until commit. Next step: replace only the rows of the source that changed.
2. `scan all` re-clones and re-scans every source on every run. Next step: skip a source whose commit has not changed.
3. The workers hold the whole inventory in memory and read it at start (a few hundred bytes per package: fine at 100,000 packages, wasteful at millions, and a restart is needed to see a new scan). Next step: match in the database, as Connect now does.
4. One `AFFECTS` edge per CVE and package version: OSV data for 100,000 packages is the largest part of the graph.

### Connect: a keyed lookup instead of the whole inventory per record

`enrich_route` used to read the inventory file and walk every asset for every CVE record. It now sends the record's vendor, product and stem names to one indexed query against `inventory_keys`. Measured with the two versions of the mapping on a file of NVD-shaped records (file input, output dropped, Connect 4.122.0 in a container; rate taken from the difference between a short and a long file, so start-up time is excluded):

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

## What would fail first in production

1. **The model endpoint.** One Ollama instance, seconds per call, up to eight calls per CVE (route, extract plus two repairs, decide, second extraction plus two repairs). A bulk NVD update inside the age window fills the priority lane faster than it drains. Lag grows; nothing is lost. First fix: more workers against a model pool, and a lane-specific deployment so priority is not behind standard.
2. **NVD rate limits.** 5 requests per 30 s without a key. A long outage is caught up in 24-hour windows, each several pages.
3. **Inventory matching by name.** Normalised vendor and product strings (now rows in `inventory_keys`). A product the publisher names differently is missed in Connect and never reaches the model. This is a silent miss, the worst kind here.
4. **Version comparison.** Dotted numbers only. Maven qualifiers, dates and build tags compare as "not known", which pushes results to review rather than to a wrong answer.
5. **Advisory fetching.** Pages behind JavaScript, logins or bot protection return nothing; the model then reads only the NVD description and confidence drops.
6. **The alert path.** Result and alert are two produces, not one transaction. If the alert write fails after the result was written and stored, the replay is skipped as unchanged and the alert is never sent.
7. **Re-triage of ignored KEV entries.** A recent KEV entry whose record is rejected or has no description gets no triage row and is refetched from NVD every KEV run until it is 14 days old.
8. **Prompt size.** Ollama's default context without a GPU is 4096 tokens and a longer prompt is cut silently. Compose sets `OLLAMA_CONTEXT_LENGTH=8192`. A different model server needs its own setting; nothing in the worker detects a cut prompt.

## Found by the failure drills (10 December 2026)

Run on the compose stack with the workers pointed at the host's Ollama. The drill table is in the README.

- **A database outage dead-lettered healthy records.** The worker reads Postgres at the start of each record. With Postgres stopped, a new record failed three quick retries and went to `triage.dlq` (dead letters 6 to 8 in 20 s). The worker now waits for the database the way it waits for the model (`cmd/worker/main.go`, the consumer's `Gate` and `Down`).
- **A 403 from the model endpoint dead-lettered every record.** A proxy that refused the request (Ollama rejects an unknown `Host` header with 403) was classed as a bad request: six records dead-lettered within seconds. 401 and 403 now count as the endpoint being down (`internal/llm/client.go`, `classify`).
- **`docker-compose up --build` could fail.** Three services built the same image tag at once: `image "uc1-cvetriage:local": already exists`. Only `api` builds it now.
- **Dead letters from the results sink had no reason.** They now carry `dlq-error`, like the worker's.
- **There was no way to replay the dead-letter topic.** `make replay-dlq` copies each record back to the topic named in its `dlq-topic` header.
- **Enrichment handles about 10 CVEs a second.** That is the EPSS rate limit: a recent CVE with no inventory product hit needs one EPSS request. Three 2,600-record windows in a row left a backlog of 7,500 that drained at 10 a second with Connect at 3% CPU. Normal volume (about 2,600 changed records in 21 hours) is far below that; a long catch-up is not. Batching ids into one EPSS request removes the limit.
- **A vendor name alone fills the standard lane.** Of the first 2,245 live records, 487 went to `cve.standard`: 455 because the vendor is one we buy from, and 401 of those were Microsoft (the monthly patch batch, published the day before). 32 were old CVEs with a product hit (the "product hit wins" rule) and 6 had no product data and CVSS 7 or more. 59 went to `cve.priority`. At the measured 20 to 70 s a CVE on one local model, that one day of standard-lane records is several hours of model time. The priority lane is not held up by it (separate worker and consumer group), but in compose both workers share one model.
- **A long prompt is refused, not cut.** With `OLLAMA_CONTEXT_LENGTH=8192`, two advisory pages at 12,000 characters each plus a repair round made a prompt the bundled Ollama rejected with status 400, and the record was dead-lettered (`CVE-2026-104883` in the demo run). The worker now caps advisory text at 7,300 characters a page (`FETCH_MAX_CHARS`, derived from the 8k context in `docker-compose.yml`). The worker still has no token count of its own, so a different model or context size needs the cap re-chosen.
- **Decided after that measurement: a vendor hit needs a signal.** A CVE from a vendor we buy from that names no product of ours is triaged only at CVSS 7.0 or more (`CVSS_STANDARD`); exploited or EPSS 0.1 or more (`EPSS_PRIORITY`) already sent it to priority. The rest go to `cve.ignored` with `ignored_reason: vendor_only_no_signal`, so they can be found and replayed. Measured on a later 26-hour live window (2,000 records, 10 December 2026, the day after Microsoft's monthly batch): 283 vendor-only records, of which 168 still went to standard, 4 to priority, 77 were ignored by the new rule and 34 were already ignored as old. The standard lane fell from 314 to 237 records, about a quarter, not the order of magnitude the rule might suggest: most of a patch batch scores 7 or higher (106 of 184 Microsoft records stayed). What the rule costs: a medium-severity flaw in a product whose name the inventory spells differently from the publisher is no longer read by the model.
- **Every Connect restart re-reads the whole KEV list.** 1,815 events and 1,815 lookups each time (`kev.events` reached 12,706 after seven restarts). Harmless, compacted, and not free.
- **Cost per CVE with advisory pages** was 3 to 6 model calls and 6 to 71 s on the host model, with four calls in flight against a server that answers one at a time. Rejected answers ("invalid_fields") were common; the repair loop absorbed them.

## Not verified

- **Label quality.** No CVE has a human-checked answer. The drills check that results flow and survive failures, not that P2 versus P3 is right.
- **The drills on the bundled CPU model.** They ran against the host's Ollama (4,096-token context, the host default), reached through a TCP proxy. The bundled path was started and timed in the Docker phase, not drilled.
- **A crash in the middle of the write to `cve.raw`.** The drill covered "written, cursor not saved" (deterministic, by stopping Postgres first) and "killed after both". A kill between two records of one window was not hit.
- **Redpanda down for a long time.** It was restarted (seconds), not held down.
- **More than one worker per lane, and a rebalance while records are in flight.**
- **A hosted model endpoint** (needs a key), TLS and SASL to the broker.
- **`docker compose` (the plugin) and Docker Desktop.** Only `docker-compose` 5.8.1 on colima.
- **CI.** The workflow file is still a header comment.
