# seed/

Data shipped with the repository.

| File | What it is |
|---|---|
| `infrastructure.json` | The declared half of the inventory: 21 appliances, platforms and servers that no repository lists. Each carries `notes` (deployment facts such as `active_directory_auth_enabled: yes`) used to test advisory preconditions. `aliases` maps alternative vendor spellings, and a publisher's other name for a product we run ("Grafana OSS" for Grafana), to one name; keys and values are lowercase letters and digits only, the form names are compared in. |
| `sample-repo/` | The scanned half: dependency manifests, an SBOM and one small Go service. `scan inventory` turns it into assets. See its README. |
| `inventory.json` | Generated, git-ignored: `infrastructure.json` plus the scan of `sample-repo/`. Written by `make inventory`; compose builds the same file into a volume at start. Read by the Go worker; the `graph-load` service turns the same file into the keys the Connect pre-filter looks up, so there is one source of truth. |
| `reach.json`, `vulns.json`, `images/` | Generated, git-ignored, written by `make repo-check`: the reachability report, the OSV report and one CycloneDX file per scanned image. |
| `keys.json` | Generated, git-ignored, written by `make inventory`: the lookup keys (`vendor`, `product`, `stem`, `cve`) that `scan load` puts into the `inventory_keys` table. The Connect unit tests answer the inventory lookup from this file. |
| `repos.json`, `repos/` | The sources file for `scan all` and its three small fixture repositories: `payments` (Go, `golang.org/x/text` 0.3.5, calls `language.Parse`), `search` (Go, the same module at 0.3.6, does not call it) and `reports` (Python, `poetry.lock` with jinja2 3.1.2). One CVE, CVE-2021-38561, reaches the first two at different versions with different reachability. |
| `osv_skip.json` | Patterns for package names never sent to OSV (`scan vulns` and `scan all`, `-osv-skip`). Shipped empty. Each pattern must start with `^` and end with `$`; a bad file stops the scan before anything is sent. |
| `graph/` | Generated, git-ignored, written by `make repo-graph`: `scan.json` (one snapshot per source) and the `inventory.json`, `reach.json`, `vulns.json` derived from it. |
| `nvd_demo.json` | Eleven real NVD records, one per routing path, replayed by default when `NVD_OFFLINE=1` so the demo finishes in minutes on a CPU model. Two are from `nvd_sample.json`; nine were fetched from NVD on 10 December 2026 because the sample has no known-exploited, rejected, old or vendor-only record, and none in a Go module, a Python lockfile or an image. See the table below. `shortcut:` "recent" is measured from today, so after early January 2027 the three recent triaged records count as old: the two product hits move to the standard lane and the vendor-only one is ignored. Record a fresh page then, or raise `MAX_AGE_DAYS`. |
| `nvd_sample.json` | A recorded NVD API 2.0 response (60 CVEs published 7 to 9 December 2026): the records that touch the inventory plus a slice of unrelated ones. Replayed by `connect/offline/ingest_nvd.yaml` when `NVD_OFFLINE=1` and `NVD_SAMPLE_PATH=/seed/nvd_sample.json`. |

## The demo set

| CVE | Path it shows | Lane |
|---|---|---|
| `CVE-2026-104883` | Contao: a scanned package (`cms/composer.lock`), in an affected version (5.3.10, affected below 5.3.50) | priority |
| `CVE-2026-137192` | protobuf.js: a scanned package (`web/package-lock.json`), in a version that is not affected (7.2.4, affected from 8.2.0) | priority |
| `CVE-2021-38561` | `golang.org/x/text`: the NVD record names no product ("n/a") and is years old, so by name it would be ignored. With `REACH_PATH` set, the code scan found it in `svc/go.mod` at 0.3.5 with a call path to `language.Parse` | standard with the report, ignored without (`ignored_reason: old`) |
| `CVE-2025-59718` | FortiOS: on the CISA known-exploited list, a product we run, in an affected version (7.4.4, affected to 7.4.8). Published a year ago; age does not matter for an exploited flaw. P1 needs the KEV list, which Connect downloads from CISA at start | priority |
| `CVE-2024-22195` | Jinja2: pinned at 3.1.2 in `api/poetry.lock`. NVD says "pallets / jinja"; the lockfile says `jinja2`. With `VULNS_PATH` set, OSV ties the exact version to the CVE | standard with the report, ignored without (`ignored_reason: old`) |
| `CVE-2021-36159` | apk-tools 2.12.5-r1 inside the image `alpine:3.14.0`. The NVD record names no product. With `VULNS_PATH` set and the image in the inventory, OSV's Alpine advisory ties it to the image | standard with the report, ignored without (`ignored_reason: old`) |
| `CVE-2026-142383` | FortiWeb: a vendor we buy from, a product we do not list, CVSS 9.8 | standard |
| `CVE-2025-4437` | OpenShift Container Platform 4: over 30 days old, but a product we run | standard |
| `CVE-2026-130017` | Apache Polaris: a vendor we buy from, a product we do not list, CVSS 6.1, EPSS under 0.1 | ignored, `ignored_reason: vendor_only_no_signal` |
| `CVE-2026-119327` | uv: nothing links it to the inventory | ignored, `ignored_reason: not_in_inventory` |
| `CVE-2026-102629` | Rejected by its publisher | ignored, `ignored_reason: rejected` |
