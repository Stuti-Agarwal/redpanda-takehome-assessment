# seed/

Data shipped with the repository.

| File | What it is |
|---|---|
| `sbom.json` | The software inventory: 41 assets. Vendor products carry `notes` (deployment facts such as `active_directory_auth_enabled: yes`) used to test advisory preconditions; open-source packages carry an `ecosystem`. `aliases` maps alternative vendor spellings to one name; keys and values are lowercase letters and digits only, the form names are compared in. Read by both the Connect pre-filter and the Go worker, so there is one source of truth. |
| `nvd_sample.json` | A recorded NVD API 2.0 response (60 CVEs published 7 to 9 December 2026): the records that touch the inventory plus a slice of unrelated ones. Replayed by `connect/offline/ingest_nvd.yaml` when `NVD_OFFLINE=1`, so a demo does not depend on NVD being reachable. |

Still to come: `eval_set.jsonl` (labelled CVEs for `cmd/eval`), `kev_add.json` (a simulated KEV addition for the demo) and `demo-app/` (manifests for the dry-run fix diff).
