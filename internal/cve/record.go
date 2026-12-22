// Input types: Record (enriched CVE from Connect), Reference, Affected, Signals, and Document (a fetched advisory).
// ParseRecord and Validate: strict decode, CVE ID format and required fields.
// ScoreBand: the priority CVSS and EPSS suggest alone, shared by the rules fallback and InputHash.
// InputHash: stable hash of the fields that matter, used to skip unchanged records. Imports nothing else from this repo.

package cve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Record is one CVE as projected by the enrich_route pipeline.
type Record struct {
	ID           string      `json:"id"`
	Description  string      `json:"description"`
	VulnStatus   string      `json:"vuln_status"`
	LastModified string      `json:"last_modified"`
	References   []Reference `json:"references"`
	Affected     []Affected  `json:"affected"`
	Signals      Signals     `json:"signals"`
	// Reason is set when the record was re-queued, for example "kev_added".
	Reason string `json:"reason,omitempty"`
	// Version is the record's place in cve.raw: epoch * 2^44 + offset
	// (stamped by enrich_route; dev/topics.sh raises the epoch when it
	// creates cve.raw). It grows with every new record for a CVE, also when
	// a broker clock is behind or the topic is recreated, so the sink uses it
	// to reject stale results.
	Version int64 `json:"version"`
}

// Reference is a link published with the CVE.
type Reference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// Affected is the product data supplied by the CVE's publisher, when present.
type Affected struct {
	Vendor  string  `json:"vendor"`
	Product string  `json:"product"`
	Ranges  []Range `json:"ranges,omitempty"`
	// DefaultStatus is the publisher's status for a version no entry lists:
	// "affected", "unaffected" or "" (CVE record format `defaultStatus`).
	DefaultStatus string `json:"default_status,omitempty"`
	// Unaffected are the ranges the publisher marks not affected.
	Unaffected []Range `json:"unaffected,omitempty"`
}

// Signals are the cheap, structured facts added before any model call.
type Signals struct {
	// KEV is Connect's routing hint. The pipeline re-checks the store before
	// applying the P1 rule, so this field alone never decides a priority.
	KEV         bool    `json:"kev"`
	EPSS        float64 `json:"epss"`
	CVSSVersion string  `json:"cvss_version,omitempty"`
	CVSSScore   float64 `json:"cvss_score,omitempty"`
	// EPSSUnavailable: the EPSS lookup failed when the record was routed,
	// so EPSS is unknown and its 0 is not a score. In InputHash, so a result
	// decided while EPSS was unknown is triaged again once EPSS is back. A
	// record whose only change is this flag keeps a stored result that had
	// EPSS (triage.Pipeline.keepsEPSS).
	EPSSUnavailable bool `json:"epss_unavailable,omitempty"`
}

// Document is the text of a fetched advisory page.
type Document struct {
	URL       string    `json:"url"`
	Text      string    `json:"-"`
	Hash      string    `json:"hash"`
	FetchedAt time.Time `json:"fetched_at"`
	// VendorEvidence says what makes this the vendor's own page, or is
	// empty: one of the Evidence constants below. It is recorded on the
	// result and counted in a metric; no check reads it yet.
	VendorEvidence string `json:"vendor_evidence"`
}

// Kinds of vendor evidence on a page, set by fetch (all but repo_org) and
// triage (repo_org, which needs the matched packages).
const (
	// EvidenceNVDTag: NVD tagged the reference "Vendor Advisory". NVD sets
	// the tag, not the page's author.
	EvidenceNVDTag = "nvd_tag"
	// EvidenceRepoOrg: a github.com/<org>/ page whose org owns the GitHub
	// repository of a matched Go module.
	EvidenceRepoOrg = "repo_org"
	// EvidenceDomainAlias: the page's registered domain is one the vendor owns
	// under another name (fetch's vendorDomains table).
	EvidenceDomainAlias = "domain_alias"
	// EvidenceDomain: the page's registered domain is the vendor's name.
	EvidenceDomain = "domain"
)

var idPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// ValidID reports whether s is a well-formed CVE identifier.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// ParseRecord decodes and validates one input record.
func ParseRecord(b []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, fmt.Errorf("decode record: %w", err)
	}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Validate checks the fields the pipeline cannot work without.
func (r Record) Validate() error {
	var errs []error
	if !ValidID(r.ID) {
		errs = append(errs, fmt.Errorf("invalid cve id %q", r.ID))
	}
	if strings.TrimSpace(r.Description) == "" {
		errs = append(errs, errors.New("empty description"))
	}
	if r.Version < 0 {
		errs = append(errs, fmt.Errorf("negative version %d", r.Version))
	}
	return errors.Join(errs...)
}

// ScoreBand is the priority that severity and exploitation probability
// suggest on their own, before the hard rules bound it.
// CVSS 9 and 7 are the Critical and High floors of the CVSS v3/v4 rating
// scale; EPSS 0.1 matches EPSS_PRIORITY in enrich_route.yaml.
// shortcut: EPSS 0.5 has no published source, replace it once the eval
// measures where EPSS starts to predict exploitation in this inventory.
func ScoreBand(cvss, epss float64) Priority {
	switch {
	case cvss >= 9 || epss >= 0.5:
		return P2
	case cvss >= 7 || epss >= 0.1:
		return P3
	}
	return P4
}

// InputHash identifies the content a triage decision depends on, so a record
// whose hash matches the stored one is skipped. CVSS and EPSS enter only as
// their ScoreBand: a band change moves the rules fallback, while drift inside
// a band is not worth a new model call even though the model reads the raw
// scores. kev is passed in because the caller holds the authoritative value.
func (r Record) InputHash(kev bool) string {
	urls := make([]string, len(r.References))
	for i, ref := range r.References {
		urls[i] = ref.URL
	}
	sort.Strings(urls)
	// Marshalling a fixed struct gives a stable byte sequence; the error is
	// impossible for these field types.
	b, _ := json.Marshal(struct {
		Desc     string
		URLs     []string
		Affected []Affected
		KEV      bool
		Reason   string
		Band     Priority
		NoEPSS   bool `json:",omitempty"` // omitted when false, so hashes stored before it still match
	}{r.Description, urls, r.Affected, kev, r.Reason, ScoreBand(r.Signals.CVSSScore, r.Signals.EPSS), r.Signals.EPSSUnavailable})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
