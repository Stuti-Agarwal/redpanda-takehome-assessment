// Ties scan results (govulncheck findings, OSV entries) to the inventory assets built from the same repository or image, manifest and version.
// A finding counts only for the asset whose module, repository and version it names; hand-written assets and other repositories are never touched.
// nameOnlyMatch is the guard for scanned packages that matched a CVE on a bare name.

package triage

import (
	"slices"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

// scanHits returns the inventory assets a scan tied to cveID by exact
// package and version, whatever name the CVE record uses for the product:
// govulncheck findings (with a reachability verdict) and OSV entries (with
// none). fixed is the fixed version the scanner names; ordered is false
// when it is a distribution version, which must not be compared as dotted
// numbers.
func (p *Pipeline) scanHits(cveID string) (hits []cve.AssetHit, fixed string, ordered bool) {
	ordered = true
	for _, f := range p.d.Reach.Findings(cveID) {
		for _, a := range p.d.Inventory.ByPackage(f.Repo, f.Module) {
			found := strings.TrimPrefix(f.FoundVersion, "v")
			if (f.Source != "" && f.Source != a.Source) || (found != "" && found != a.Version) {
				continue
			}
			hits = append(hits, cve.AssetHit{Name: a.Name, Version: a.Version, Affected: cve.Yes, Precondition: cve.Unknown,
				Package: a.Package, Source: a.Source, Repo: a.Repo, Reachable: f.Reachable, ConfirmedBy: "govulncheck",
				Ecosystem: a.Ecosystem, Fixed: strings.TrimPrefix(f.FixedVersion, "v")})
			if fixed == "" {
				fixed = strings.TrimPrefix(f.FixedVersion, "v")
			}
		}
	}
	for _, v := range p.d.Vulns.ByCVE(cveID) {
		for _, a := range p.d.Inventory.ByPackage(v.Repo, v.Package) {
			if v.Source != a.Source || v.Version != a.Version ||
				slices.ContainsFunc(hits, func(h cve.AssetHit) bool { return h.Name == a.Name }) {
				continue
			}
			// OSV says the package is affected; nothing here can say whether
			// its vulnerable code is used.
			note := "no call-path scanner for " + a.Ecosystem + " packages in this build"
			if strings.HasPrefix(a.Source, "image:") {
				note = "an image scan lists installed packages, not which code runs"
			}
			hits = append(hits, cve.AssetHit{Name: a.Name, Version: a.Version, Affected: cve.Yes, Precondition: cve.Unknown,
				Package: a.Package, Source: a.Source, Repo: a.Repo, Reachable: cve.Unknown, ReachNote: note, ConfirmedBy: "osv:" + v.ID,
				Ecosystem: a.Ecosystem, Fixed: v.Fixed})
			if fixed == "" && v.Fixed != "" {
				fixed, ordered = v.Fixed, !strings.Contains(v.Ecosystem, ":")
			}
		}
	}
	return hits, fixed, ordered
}

// symbolsFor returns the vulnerable functions the code scan reached in the
// repository and module of one asset, never those of another repository.
func (p *Pipeline) symbolsFor(cveID string, h cve.AssetHit) []string {
	for _, f := range p.d.Reach.Findings(cveID) {
		if f.Repo == h.Repo && strings.EqualFold(f.Module, h.Package) && (f.Source == "" || f.Source == h.Source) {
			return f.Symbols
		}
	}
	return nil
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
				// The scanner's exact match outranks a name match, the
				// publisher's vendor name included: the scan tied the CVE
				// to this exact package and version.
				m.Assets[i].Affected, m.Assets[i].Reachable, m.Assets[i].NameOnly = cve.Yes, h.Reachable, false
				m.Assets[i].MatchedBy = ""
				m.Assets[i].ReachNote, m.Assets[i].ConfirmedBy = h.ReachNote, h.ConfirmedBy
				m.Assets[i].Fixed = h.Fixed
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

// scanRemediation suggests moving to the scanner's fixed version, for when
// the advisory text gave none that fits the scanned asset. A distribution's
// fixed version (ordered false) is passed on as an upgrade and never
// compared: whether it is "non-breaking" is not ours to compute.
func scanRemediation(hits []cve.AssetHit, fixed string, ordered bool) *cve.Remediation {
	if len(hits) == 0 || fixed == "" {
		return nil
	}
	if !ordered {
		return &cve.Remediation{Action: cve.ActionUpgrade, From: hits[0].Version, To: fixed}
	}
	r := match.Remediate(cve.Match{InInventory: true, Affected: cve.Yes, Assets: hits}, cve.Extraction{FixedVersions: []string{fixed}}, cve.ClassOSSPackage)
	if r == nil || r.Action != cve.ActionBump {
		return nil
	}
	return r
}

// nameOnlyMatch reports whether the match rests only on scanned packages
// matched with no vendor to compare (npm and PyPI give none, and a CVE may
// name none), so a CVE for any product called "server" or "config" would
// match them.
//
// Rule "name-only match needs review": such a result is never published on
// its own; a person confirms it. A scan that ties the exact package version
// to the CVE (govulncheck, or an OSV entry) lifts it. OSV having no entry
// lifts nothing and clears nothing. A model yes on the name lifts it too.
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
