// Package scan builds a software inventory from a repository's dependency manifests (go.mod, package-lock.json, requirements.txt).
// It only reads files: nothing from the repository is executed, and nothing outside the given root is opened.
// The assets it returns load into match.Inventory unchanged, so Connect and the worker need no other change.
package scan
