// Report is the file `scan vulns` writes; Index answers "which scanned packages does OSV say this CVE affects?" over one loaded report.
// A nil Index answers "nothing", so the check stays optional for callers.
// An entry is a positive statement only. A package with no entry was either not affected or not checked; the report cannot tell which, and callers must not read it as "safe".

package osv

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"cvetriage/internal/match"
)

// Vuln says: OSV lists this advisory as affecting this package at this
// version, found in this manifest or image.
type Vuln struct {
	Repo    string `json:"repo"`
	Source  string `json:"source"`
	Package string `json:"package"`
	Version string `json:"version"`
	// Ecosystem and Name are what was sent to OSV; Name differs from
	// Package for a distribution's binary package (libcrypto1.1 is openssl).
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	ID        string   `json:"id"`
	CVEs      []string `json:"cves,omitempty"`
	Aliases   []string `json:"aliases,omitempty"`
	Ranges    []Range  `json:"ranges,omitempty"`
	// Fixed is the lowest fixed version above ours when versions can be
	// ordered; for a distribution it is set only when the advisory names
	// exactly one, because distribution versions are not compared here.
	Fixed string `json:"fixed,omitempty"`
	// Repository is the package's GitHub repository when the advisory names
	// one; the worker reads release notes from it when that is switched on.
	Repository string `json:"repository,omitempty"`
}

// Report is one run of the check.
type Report struct {
	Database string `json:"database"`
	Checked  int    `json:"checked"` // distinct package versions asked about
	Vulns    []Vuln `json:"vulns"`
}

// NewVuln builds the report entry for one advisory and one scanned asset.
func NewVuln(a match.Asset, p Package, adv Advisory) Vuln {
	v := Vuln{Repo: a.Repo, Source: a.Source, Package: a.Package, Version: a.Version,
		Ecosystem: p.Ecosystem, Name: p.Name, ID: adv.ID, Aliases: adv.Aliases}
	for _, id := range append(append([]string{adv.ID}, adv.Aliases...), adv.Upstream...) {
		if strings.HasPrefix(id, "CVE-") && !contains(v.CVEs, id) {
			v.CVEs = append(v.CVEs, id)
		}
	}
	sort.Strings(v.CVEs)
	for _, ref := range adv.References {
		if ref.Type == "PACKAGE" && v.Repository == "" && RepoForm.MatchString(ref.URL) {
			v.Repository = ref.URL
		}
	}
	var fixed []string
	for _, aff := range adv.Affected {
		// PyPI names are compared the way the registry does.
		if aff.Package.Ecosystem != p.Ecosystem || !strings.EqualFold(normal(aff.Package.Name), normal(p.Name)) {
			continue
		}
		for _, r := range aff.Ranges {
			if r.Type == "GIT" {
				continue // commits, not versions
			}
			v.Ranges = append(v.Ranges, r)
			for _, e := range r.Events {
				if e.Fixed != "" && !contains(fixed, e.Fixed) {
					fixed = append(fixed, e.Fixed)
				}
			}
		}
	}
	if strings.Contains(p.Ecosystem, ":") {
		// A distribution release: its version order is not dotted numbers.
		if len(fixed) == 1 {
			v.Fixed = fixed[0]
		}
		return v
	}
	for _, f := range fixed {
		if c, ok := match.Compare(f, a.Version); !ok || c <= 0 {
			continue
		}
		if c, ok := match.Compare(f, v.Fixed); v.Fixed == "" || ok && c < 0 {
			v.Fixed = f
		}
	}
	return v
}

func normal(name string) string {
	return strings.NewReplacer("_", "-", ".", "-").Replace(name)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// RepoForm is the only shape of repository URL that is kept or fetched from.
var RepoForm = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// idForm bounds an advisory id to 64 characters. shortcut: a cap of ours,
// not OSV's rule; revisit if a real id is rejected.
var idForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// Index holds a report's entries by CVE id. Read-only after Load.
type Index struct {
	byCVE map[string][]Vuln
}

// NewIndex builds an Index from entries.
func NewIndex(vulns []Vuln) *Index {
	ix := &Index{byCVE: map[string][]Vuln{}}
	for _, v := range vulns {
		for _, id := range v.CVEs {
			ix.byCVE[id] = append(ix.byCVE[id], v)
		}
	}
	return ix
}

// Load reads a report written by `scan vulns`.
func Load(path string) (*Index, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("vulnerability report: %w", err)
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("vulnerability report %s: %w", path, err)
	}
	for i, v := range r.Vulns {
		if v.Package == "" || v.ID == "" {
			return nil, fmt.Errorf("vulnerability report %s: entry %d has no package or id", path, i)
		}
		if v.Repository != "" && !RepoForm.MatchString(v.Repository) {
			return nil, fmt.Errorf("vulnerability report %s: entry %d has a repository that is not a GitHub repository URL", path, i)
		}
		// Ids come from an outside database and end up on the board.
		for _, id := range append([]string{v.ID}, v.CVEs...) {
			if !idForm.MatchString(id) {
				return nil, fmt.Errorf("vulnerability report %s: entry %d has an id that is not an id: %.40q", path, i, id)
			}
		}
	}
	return NewIndex(r.Vulns), nil
}

// ByCVE returns the scanned packages OSV says a CVE affects.
func (ix *Index) ByCVE(id string) []Vuln {
	if ix == nil {
		return nil
	}
	return ix.byCVE[id]
}
