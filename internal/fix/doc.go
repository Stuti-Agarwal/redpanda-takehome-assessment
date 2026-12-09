// Package fix is the optional dry-run remediation: it turns a non-breaking version bump into a one-line manifest diff.
// Opening a real pull request is opt-in and needs both GITHUB_TOKEN and FIX_REPO.
// Nothing else depends on this package, so it can be removed without touching the pipeline.
package fix
