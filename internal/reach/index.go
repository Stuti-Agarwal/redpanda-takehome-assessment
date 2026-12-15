// Report is the file `scan reach` writes; Index answers lookups by CVE over one loaded report.
// A nil Index answers "no finding" to everything, so reachability stays optional for callers.

package reach

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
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

// Findings returns every finding for a CVE, one per module and repository.
func (ix *Index) Findings(cveID string) []Finding {
	if ix == nil {
		return nil
	}
	return ix.byCVE[cveID]
}

// Unpinned returns, sorted, the CVE ids of findings that tie to no asset of
// inv (Finding.Pins): a standard-library finding when the inventory has no
// toolchain asset (`scan inventory` makes none; `scan all` does), or a
// module go.mod replaces. Such a finding lifts nothing, so the caller says so.
func (ix *Index) Unpinned(inv *match.Inventory) []string {
	if ix == nil {
		return nil
	}
	var ids []string
	for id, fs := range ix.byCVE {
		for _, f := range fs {
			if !slices.ContainsFunc(inv.ByPackage(f.Repo, f.Module), f.Pins) {
				ids = append(ids, id)
				break
			}
		}
	}
	slices.Sort(ids)
	return ids
}
