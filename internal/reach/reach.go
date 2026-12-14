// Finding and Parse: turn govulncheck's JSON stream into one finding per CVE and module.
// Reachable is yes when a call path reaches a vulnerable function, no when the module is only required or imported, unknown when the scan could not tell.
// A CVE that is absent from the output gets no finding at all, which callers must treat as "not scanned", never as "no".

package reach

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

// Finding is what one scan of one repository says about one vulnerability
// in one module.
type Finding struct {
	// CVE is the CVE id, or the Go vulnerability id (GO-2024-0001) when the
	// database lists no CVE for it.
	CVE          string `json:"cve"`
	Module       string `json:"module"`            // module path; "stdlib" for the standard library
	Package      string `json:"package,omitempty"` // most specific vulnerable package the repo imports
	FoundVersion string `json:"found_version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	// Reachable: yes means a call path from the repo's code reaches a
	// vulnerable function; no means the module is required (and perhaps
	// imported) but no such path was found; unknown means this scan could
	// not look for call paths.
	Reachable cve.Tri  `json:"reachable"`
	Symbols   []string `json:"symbols,omitempty"` // vulnerable functions that are reached
	Repo      string   `json:"repo,omitempty"`
	// Source is the scanned module's go.mod, relative to the repository
	// root: the same path the inventory records for the asset.
	Source string `json:"source,omitempty"`
}

// Pins reports whether a, an asset match.Inventory.ByPackage returned for
// the finding's repository and module, is the go.mod and version the scan
// saw. A module that go.mod replaces fails, and so does the scanning host's
// stdlib unless it is the Go the go.mod builds with: the toolchain line's
// version, or with only a go line (a floor) any version at or above it.
func (f Finding) Pins(a match.Asset) bool {
	found := strings.TrimPrefix(f.FoundVersion, "v")
	if f.Source != "" && f.Source != a.Source {
		return false
	}
	if c, ok := match.Compare(found, a.Version); a.VersionFloor && ok {
		return c >= 0
	}
	return found == "" || found == a.Version
}

// The parts of govulncheck's messages that are read here. The format is
// documented in golang.org/x/vuln/internal/govulncheck (protocol v1.0.0):
// a stream of objects, each with exactly one of these fields set.
type message struct {
	Config *struct {
		ScanLevel string `json:"scan_level"`
		ScanMode  string `json:"scan_mode"`
	} `json:"config"`
	OSV *struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	} `json:"osv"`
	Finding *struct {
		OSV          string `json:"osv"`
		FixedVersion string `json:"fixed_version"`
		// Trace starts at the vulnerable symbol. A frame with no function
		// is a module-level or package-level finding: required or imported,
		// not called.
		Trace []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Package  string `json:"package"`
			Function string `json:"function"`
			Receiver string `json:"receiver"`
		} `json:"trace"`
	} `json:"finding"`
}

// Parse reads a govulncheck JSON stream. A stream without a config message
// is an error: it means the scanner did not run to the point of reporting,
// and an empty list would read as "nothing found".
func Parse(r io.Reader) ([]Finding, error) {
	type key struct{ osv, module string }
	var (
		byKey     = map[key]*Finding{}
		aliases   = map[string][]string{}
		sawConfig bool
		// Only a source scan at symbol level looks for call paths. In any
		// other mode "no call path" was never checked.
		callPaths bool
	)
	dec := json.NewDecoder(r)
	for {
		var m message
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("govulncheck output: %w", err)
		}
		switch {
		case m.Config != nil:
			sawConfig = true
			callPaths = m.Config.ScanLevel == "symbol" && m.Config.ScanMode == "source"
		case m.OSV != nil:
			aliases[m.OSV.ID] = m.OSV.Aliases
		case m.Finding != nil && len(m.Finding.Trace) > 0:
			top := m.Finding.Trace[0]
			k := key{m.Finding.OSV, top.Module}
			f := byKey[k]
			if f == nil {
				f = &Finding{Module: top.Module, FoundVersion: top.Version,
					FixedVersion: m.Finding.FixedVersion, Reachable: cve.No}
				byKey[k] = f
			}
			if top.Package != "" {
				f.Package = top.Package
			}
			if top.Function != "" {
				sym := top.Function
				if top.Receiver != "" {
					sym = top.Receiver + "." + sym
				}
				if !slices.Contains(f.Symbols, sym) {
					f.Symbols = append(f.Symbols, sym)
				}
				f.Reachable = cve.Yes
			}
		}
	}
	if !sawConfig {
		return nil, errors.New("govulncheck output has no config message: the scan did not run")
	}

	var out []Finding
	for k, f := range byKey {
		if !callPaths && f.Reachable == cve.No {
			f.Reachable = cve.Unknown
		}
		sort.Strings(f.Symbols)
		// One finding per CVE id, so a lookup by CVE finds it. With no CVE
		// alias the Go id is kept, so the finding is still reported.
		ids := cveAliases(aliases[k.osv])
		if len(ids) == 0 {
			ids = []string{k.osv}
		}
		for _, id := range ids {
			c := *f
			c.CVE = id
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Module < out[j].Module
	})
	return out, nil
}

// cveAliases returns the distinct CVE ids among a vulnerability's aliases.
func cveAliases(all []string) []string {
	var ids []string
	for _, a := range all {
		if strings.HasPrefix(a, "CVE-") && !slices.Contains(ids, a) {
			ids = append(ids, a)
		}
	}
	return ids
}
