# seed/

Data shipped with the repository.

| File | What it is |
|---|---|
| `sbom.json` | The software inventory: 41 assets. Vendor products carry `notes` (deployment facts such as `active_directory_auth_enabled: yes`) used to test advisory preconditions; open-source packages carry an `ecosystem`. `aliases` maps alternative vendor spellings to one name; keys and values are lowercase letters and digits only, the form names are compared in. Read by both the Connect pre-filter and the Go worker, so there is one source of truth. |
| `nvd_demo.json` | Eight real NVD records, one per routing path, replayed by default when `NVD_OFFLINE=1` so the demo finishes in minutes on a CPU model. Two are from `nvd_sample.json`; six were fetched from NVD on 10 December 2026 because the sample has no known-exploited, rejected, old or vendor-only record. See the table below. `shortcut:` "recent" is measured from today, so after early January 2027 the three recent triaged records count as old: the two product hits move to the standard lane and the vendor-only one is ignored. Record a fresh page then, or raise `MAX_AGE_DAYS`. |
| `nvd_sample.json` | A recorded NVD API 2.0 response (60 CVEs published 7 to 9 December 2026): the records that touch the inventory plus a slice of unrelated ones. Replayed by `connect/offline/ingest_nvd.yaml` when `NVD_OFFLINE=1` and `NVD_SAMPLE_PATH=/seed/nvd_sample.json`. |

## The demo set

| CVE | Path it shows | Lane |
|---|---|---|
| `CVE-2026-104883` | Contao: a product we run, in an affected version (5.3.10, affected below 5.3.50) | priority |
| `CVE-2026-137192` | protobuf.js: a product we run, in a version that is not affected (7.2.4, affected from 8.2.0) | priority |
| `CVE-2025-59718` | FortiOS: on the CISA known-exploited list, a product we run, in an affected version (7.4.4, affected to 7.4.8). Published a year ago; age does not matter for an exploited flaw. P1 needs the KEV list, which Connect downloads from CISA at start | priority |
| `CVE-2026-142383` | FortiWeb: a vendor we buy from, a product we do not list, CVSS 9.8 | standard |
| `CVE-2025-4437` | OpenShift Container Platform 4: over 30 days old, but a product we run | standard |
| `CVE-2026-130017` | Apache Polaris: a vendor we buy from, a product we do not list, CVSS 6.1, EPSS under 0.1 | ignored, `ignored_reason: vendor_only_no_signal` |
| `CVE-2026-119327` | uv: nothing links it to the inventory | ignored |
| `CVE-2026-102629` | Rejected by its publisher | ignored |

Still to come: `eval_set.jsonl` (labelled CVEs for `cmd/eval`), `kev_add.json` (a simulated KEV addition for the demo) and `demo-app/` (manifests for the dry-run fix diff).
