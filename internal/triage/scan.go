// Ties a code scan's findings to the inventory assets built from the same repository and manifest.
// A finding counts only for the asset whose module, repository and version it names; hand-written assets and other repositories are never touched.
// nameOnlyMatch is the guard for scanned packages that matched a CVE on a bare name.

package triage

import (
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

// scanHits returns the inventory assets a code scan found vulnerable to
// cveID, each with the scan's verdict, and the fixed version the scanner
// names. The scanner matched on the exact module path and version, so these
// are affected whatever name the CVE record uses for the product.
func (p *Pipeline) scanHits(cveID string) (hits []cve.AssetHit, fixed string) {
	for _, f := range p.d.Reach.Findings(cveID) {
		for _, a := range p.d.Inventory.ByPackage(f.Repo, f.Module) {
			found := strings.TrimPrefix(f.FoundVersion, "v")
			if (f.Source != "" && f.Source != a.Source) || (found != "" && found != a.Version) {
				continue
			}
			hits = append(hits, cve.AssetHit{Name: a.Name, Version: a.Version, Affected: cve.Yes, Precondition: cve.Unknown,
				Package: a.Package, Source: a.Source, Repo: a.Repo, Reachable: f.Reachable})
			if fixed == "" {
				fixed = strings.TrimPrefix(f.FixedVersion, "v")
			}
		}
	}
	return hits, fixed
}

// withScan puts the scan's hits on the match: an asset already matched by
// name gets the verdict, one the names missed is added. Reachable becomes
// "no" only when every asset that may be affected was scanned and none
// calls the vulnerable code.
func withScan(m cve.Match, hits []cve.AssetHit) cve.Match {
	if len(hits) == 0 {
		return m
	}
	for _, h := range hits {
		found := false
		for i := range m.Assets {
			if m.Assets[i].Name == h.Name {
				// The scanner's exact match outranks a name match.
				m.Assets[i].Affected, m.Assets[i].Reachable, m.Assets[i].NameOnly = cve.Yes, h.Reachable, false
				found = true
			}
		}
		if !found {
			m.Assets = append(m.Assets, h)
			// Nothing is known about the new asset's deployment. An asset
			// that was already matched keeps its own precondition answer.
			if m.PreconditionMet != cve.Yes {
				m.PreconditionMet = cve.Unknown
			}
		}
	}
	m.InInventory, m.Affected = true, cve.Yes
	m.Reachable = cve.No
	for _, a := range m.Assets {
		switch {
		case a.Affected == cve.No:
		case a.Reachable == cve.Yes:
			m.Reachable = cve.Yes
		case a.Reachable != cve.No && m.Reachable == cve.No:
			m.Reachable = cve.Unknown // not scanned, or the scan could not tell
		}
	}
	return m
}

// scanRemediation suggests the bump to the scanner's fixed version, for when
// the advisory text gave none that fits the scanned asset.
func scanRemediation(hits []cve.AssetHit, fixed string) *cve.Remediation {
	if len(hits) == 0 || fixed == "" {
		return nil
	}
	r := match.Remediate(cve.Match{InInventory: true, Affected: cve.Yes, Assets: hits}, cve.Extraction{FixedVersions: []string{fixed}}, cve.ClassOSSPackage)
	if r == nil || r.Action != cve.ActionBump {
		return nil
	}
	return r
}

// nameOnlyMatch reports whether the match rests only on scanned packages
// that have no publisher name (npm and PyPI give none), so a CVE for any
// product called "server" or "config" would match them.
//
// Rule "name-only match needs review": such a result is never published on
// its own; a person confirms it. A code scan naming the asset lifts it.
func nameOnlyMatch(m cve.Match) bool {
	any := false
	for _, a := range m.Assets {
		if a.Affected == cve.No {
			continue
		}
		if !a.NameOnly {
			return false
		}
		any = true
	}
	return any
}
