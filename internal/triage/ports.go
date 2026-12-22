// The small interfaces this package needs: LLM, Fetcher, KEV, Seen, Graph, Answers.
// They use only primitives and cve types, so adapters and triage never import each other.
// Fakes of these interfaces are what make every step testable without a network.

package triage

import (
	"context"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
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

// Seen returns what is stored for a CVE from its last triage: empty strings
// and 0 when it was never triaged. The pipeline uses it to skip an input
// already triaged with the same prompts and model, to keep a result decided
// with EPSS through an EPSS outage, and to tell a new P1 from a repeated one.
type Seen interface {
	Prior(ctx context.Context, id string) (inputHash, promptVersion, model, priority string, epss float64, err error)
}

// Graph answers which repositories, services and images hold a package
// version a CVE affects (the dependency graph `scan all` builds).
type Graph interface {
	BlastRadius(ctx context.Context, cveID string) ([]graph.Affected, error)
}

// Answers reads the answer cache the worker replicas share: the stored value
// for kind and key, or nil when there is none.
type Answers interface {
	Answer(ctx context.Context, kind, key string) ([]byte, error)
}
