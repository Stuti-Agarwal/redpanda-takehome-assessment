// Pipeline, Deps, Options and New.
// Run executes the steps in order: skip-if-unchanged, fetch, route, extract, match, remediate, decide, score, branch.
// Returns the Result, a skip flag, or an error already marked transient or permanent.

package triage
