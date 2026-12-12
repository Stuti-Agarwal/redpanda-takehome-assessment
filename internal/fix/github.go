// OpenPR: opt-in, called only when GITHUB_TOKEN and FIX_REPO are both set.
// One PR per CVE on branch cve-fix/<cve_id>, checked before creating so re-triage cannot open duplicates.
// Uses a fine-grained token scoped to that one repository.

package fix
