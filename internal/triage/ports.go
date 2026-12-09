// The small interfaces this package needs: LLM, Fetcher, KEV, Seen.
// They use only primitives and cve types, so adapters and triage never import each other.
// Fakes of these interfaces are what make every step testable without a network.

package triage

import (
	"context"

	"cvetriage/internal/cve"
)

// LLM is one model. The error is about the call (network, HTTP status); a
// badly formed answer is returned as text and handled by this package.
type LLM interface {
	Complete(ctx context.Context, system, user string, schema []byte) (string, error)
}

// Fetcher gets the advisory pages a CVE links to. It returns only the pages
// it could read; none at all is a normal outcome, not an error.
type Fetcher interface {
	Advisories(ctx context.Context, refs []cve.Reference, vendor string) []cve.Document
}

// KEV answers whether a CVE is on CISA's Known Exploited Vulnerabilities list.
type KEV interface {
	Listed(ctx context.Context, id string) (bool, error)
}

// Seen answers whether this exact input was already triaged with this prompt
// version, so the model need not run again.
type Seen interface {
	Unchanged(ctx context.Context, id, inputHash, promptVersion string) (bool, error)
}
