# Sample repository

The code half of the inventory. `scan inventory -repo seed/sample-repo -sbom seed/sample-repo/billing/bom.cdx.json` reads it; the
versions are chosen against the recorded CVEs in `seed/nvd_sample.json` and `seed/nvd_demo.json`.

| Manifest | Package | Version | Recorded CVE | Expected |
|---|---|---|---|---|
| `go.mod` | `github.com/qax-os/excelize/v2` | 2.9.0 | CVE-2026-104819 (`>= 2.6.0, <= 2.11.0`) | affected |
| `go.mod` | `gogs.io/gogs` | 0.13.2 | CVE-2026-84362 (`< 0.14.4`) | affected |
| `svc/go.mod` | `golang.org/x/text` | 0.3.5 | CVE-2021-38561 (`< 0.3.7`) | affected, reachable: `svc/main.go` calls `language.Parse` |
| `svc/go.mod` | `golang.org/x/text` | 0.3.5 | CVE-2022-32149 (`< 0.3.8`) | affected, not reachable: `ParseAcceptLanguage` is never called |
| `web/package-lock.json` | `css-what` | 6.1.0 | CVE-2026-141399 (`>= 3.0.0, < 8.1.0`) | affected |
| `web/package-lock.json` | `protobufjs` | 7.2.4 | CVE-2026-137193 (`< 7.6.6`) | affected; `web/package.json` pins it exactly, so a fix diff is possible |
| `web/package-lock.json` | `protobufjs` | 7.2.4 | CVE-2026-137192 (`>= 8.2.0, < 8.8.0`) | not affected |
| `web/package-lock.json` | `mongoose` | 8.9.0 | CVE-2026-142597 (`< 6.13.14`, `>= 7.0.0-rc0, < 7.8.14`) | not affected |
| `cms/composer.lock` | `contao/contao` | 5.3.10 | CVE-2026-104883 (`>= 5.0.0, < 5.3.50`) | affected |
| `api/poetry.lock` | `jinja2` | 3.1.2 | CVE-2024-22195 (fixed in 3.1.3) | affected, confirmed by OSV; direct (named in `api/pyproject.toml`); `markupsafe` beside it is transitive |
| `ml/uv.lock` | `pyyaml` | 5.3.1 | CVE-2020-14343 (fixed in 5.4), not in the recorded sets | listed; OSV reports it |
| `jobs/requirements.txt` | `ray` | 2.40.0 | CVE-2026-126195 (`< 2.57.0`) | affected |
| `jobs/requirements.txt` | `django-cms` | 5.1.1 | CVE-2026-137007 (`< 5.0.10`, `>= 5.1.0, < 5.1.1`) | not affected |
| `jobs/requirements.txt` | `requests` | not pinned | none | listed with no version |
| `billing/bom.cdx.json` | five Maven artifacts | | none | listed; shows the SBOM route for an ecosystem with no lockfile reader |

- The top-level `go.mod` has no `go.sum` and no code, on purpose: its assets carry the note `go_sum: missing`, and `scan reach` names it as skipped because it does not build.
- `svc/` is a real, buildable module, so `scan reach` has code to analyse.
- `billing/bom.cdx.json` is written by hand in the shape `syft` and `trivy` emit (CycloneDX 1.6); it is not the output of a real build.
