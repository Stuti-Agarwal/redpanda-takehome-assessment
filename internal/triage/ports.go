// The small interfaces this package needs: LLM, Fetcher, KEV, Seen.
// They use only primitives and cve types, so adapters and triage never import each other.
// Fakes of these interfaces are what make every step testable without a network.

package triage
