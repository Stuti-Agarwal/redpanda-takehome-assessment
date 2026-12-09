// Input types: Record (enriched CVE from Connect), Reference, Affected, Signals, and Document (a fetched advisory).
// ParseRecord and Validate: strict decode, CVE ID format and required fields.
// InputHash: stable hash of the fields that matter, used to skip unchanged records. Imports nothing else from this repo.

package cve
