// Package cve holds the domain types shared by every other package: the enriched CVE record that comes in and the triage result that goes out.
// It contains types, enums and their validation only: no network, no storage, no model calls.
// It imports nothing else from this repository, so every package can depend on it.
package cve
