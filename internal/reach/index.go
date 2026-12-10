// Report is the file `scan reach` writes; Index answers lookups by CVE over one loaded report.
// A nil Index answers "no finding" to everything, so reachability stays optional for callers.
// shortcut: one report file for one repository, merge the findings of several reports here when more than one repo is scanned.

package reach

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"cvetriage/internal/cve"
)

// Report is one scan of one repository.
type Report struct {
	Repo     string    `json:"repo"`
	Scanner  string    `json:"scanner"` // tool and version that produced the findings
	Findings []Finding `json:"findings"`
	// Skipped lists the go.mod files whose module could not be built and so
	// was not scanned.
	Skipped []string `json:"skipped,omitempty"`
}

// Index holds a report's findings by CVE id. It is read-only after Load,
// so every partition's goroutine may share it.
type Index struct {
	byCVE map[string][]Finding
}

// NewIndex builds an Index from findings.
func NewIndex(findings []Finding) *Index {
	ix := &Index{byCVE: map[string][]Finding{}}
	for _, f := range findings {
		ix.byCVE[f.CVE] = append(ix.byCVE[f.CVE], f)
	}
	return ix
}

// Load reads a report written by `scan reach`.
func Load(path string) (*Index, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reachability report: %w", err)
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("reachability report %s: %w", path, err)
	}
	for i := range r.Findings {
		switch f := &r.Findings[i]; {
		case f.CVE == "":
			return nil, fmt.Errorf("reachability report %s: finding %d has no cve", path, i)
		case f.Reachable != cve.Yes && f.Reachable != cve.No:
			// Anything unexpected is read as "could not tell", never as "no".
			f.Reachable = cve.Unknown
		}
		if r.Findings[i].Repo == "" {
			r.Findings[i].Repo = r.Repo
		}
	}
	return NewIndex(r.Findings), nil
}

// Lookup returns what the scan found for a CVE. pkg narrows it to one module
// or package path; empty means any. With several findings the strongest
// wins: yes, then unknown, then no. ok is false when the scan reported
// nothing for the CVE, which means "not scanned for this", not "safe".
func (ix *Index) Lookup(cveID, pkg string) (best Finding, ok bool) {
	if ix == nil {
		return Finding{}, false
	}
	for _, f := range ix.byCVE[cveID] {
		if pkg != "" && !strings.EqualFold(f.Module, pkg) && !strings.EqualFold(f.Package, pkg) {
			continue
		}
		if !ok || strength(f.Reachable) > strength(best.Reachable) {
			best, ok = f, true
		}
	}
	return best, ok
}

// Findings returns every finding for a CVE, one per module and repository.
func (ix *Index) Findings(cveID string) []Finding {
	if ix == nil {
		return nil
	}
	return ix.byCVE[cveID]
}

func strength(t cve.Tri) int {
	switch t {
	case cve.Yes:
		return 2
	case cve.No:
		return 0
	}
	return 1
}
