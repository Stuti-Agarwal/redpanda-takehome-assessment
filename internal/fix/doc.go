// Package fix is the optional dry-run remediation: it turns a non-breaking version bump into a one-line manifest diff.
// Opening a real pull request is opt-in and needs both GITHUB_TOKEN and FIX_REPO.
// Only cmd/worker wires it in, behind FIX_MANIFEST_DIR, so it can be removed without touching the pipeline.
package fix
