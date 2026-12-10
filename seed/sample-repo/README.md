# Sample repository

Dependency manifests only, no code. `scan inventory -repo seed/sample-repo` reads them, and the
versions are chosen against the recorded CVEs in `seed/nvd_sample.json`:

| Manifest | Package | Version | Recorded CVE | Expected |
|---|---|---|---|---|
| `go.mod` | `github.com/qax-os/excelize/v2` | 2.9.0 | CVE-2026-104819 (`>= 2.6.0, <= 2.11.0`) | affected |
| `go.mod` | `gogs.io/gogs` | 0.13.2 | CVE-2026-84362 (`< 0.14.4`) | affected |
| `web/package-lock.json` | `css-what` | 6.1.0 | CVE-2026-141399 (`>= 3.0.0, < 8.1.0`) | affected |
| `web/package-lock.json` | `protobufjs` | 7.2.4 | CVE-2026-137193 (`< 7.6.6`) | affected |
| `web/package-lock.json` | `mongoose` | 8.9.0 | CVE-2026-142597 (`< 6.13.14`, `>= 7.0.0-rc0, < 7.8.14`) | not affected |
| `jobs/requirements.txt` | `ray` | 2.40.0 | CVE-2026-126195 (`< 2.57.0`) | affected |
| `jobs/requirements.txt` | `django-cms` | 5.1.1 | CVE-2026-137007 (`< 5.0.10`, `>= 5.1.0, < 5.1.1`) | not affected |
| `jobs/requirements.txt` | `requests` | not pinned | none | listed with no version |

`go.sum` is absent on purpose, so the Go assets carry the note `go_sum: missing`.
