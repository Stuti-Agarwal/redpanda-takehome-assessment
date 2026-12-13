// Remediate: plain-code fix suggestion from the current version and the fixed versions.
// Cases: bump to the lowest fix in the same major, else to the lowest fix of all, vendor upgrade, upgrade to an uncomparable fix, mitigate, or nil.
// smallestFixAbove picks the lowest fixed version above the current one.
// FixFromRanges finds the first fixed version on the asset's branch in the publisher's ranges, for when the text names none.

package match

import (
	"slices"

	"cvetriage/internal/cve"
)

// Remediate suggests a fix for the first asset that may be affected. It
// returns nil when nothing we run is affected.
//
// shortcut: one suggestion per CVE, taken from the first affected asset;
// return one per asset when the inventory holds many versions of a product.
func Remediate(m cve.Match, ext cve.Extraction, class cve.AssetClass) *cve.Remediation {
	if !m.InInventory || m.Affected == cve.No {
		return nil
	}
	current := ""
	for _, a := range m.Assets {
		if a.Affected != cve.No {
			current = a.Version
			break
		}
	}

	if class == cve.ClassOSSPackage {
		if to, ok := smallestFixAbove(current, ext.FixedVersions, true); ok {
			return &cve.Remediation{Action: cve.ActionBump, From: current, To: to}
		}
		if to, ok := smallestFixAbove(current, ext.FixedVersions, false); ok {
			return &cve.Remediation{Action: cve.ActionBump, From: current, To: to}
		}
	} else if to, ok := smallestFixAbove(current, ext.FixedVersions, false); ok {
		// Servers and appliances are upgraded by an operator, never bumped
		// automatically, so "breaking" does not apply.
		return &cve.Remediation{Action: cve.ActionUpgrade, From: current, To: to}
	}
	// A fix exists but its version cannot be ordered against ours (a date,
	// a build tag, a qualifier): name it rather than hide it behind
	// "mitigate". Whether it is a breaking change is not known.
	if len(ext.FixedVersions) > 0 && !slices.ContainsFunc(ext.FixedVersions, func(f string) bool {
		_, ok := Compare(f, current)
		return ok
	}) {
		return &cve.Remediation{Action: cve.ActionUpgrade, From: current, To: ext.FixedVersions[0], Workaround: ext.Mitigation}
	}
	return &cve.Remediation{Action: cve.ActionMitigate, From: current, Workaround: ext.Mitigation}
}

// smallestFixAbove returns the lowest fixed version greater than current.
// With sameMajor it only considers fixes that keep the major version, which
// semantic versioning claims are non-breaking.
func smallestFixAbove(current string, fixed []string, sameMajor bool) (string, bool) {
	curMajor, curOK := major(current)
	best := ""
	for _, f := range fixed {
		if c, ok := Compare(f, current); !ok || c <= 0 {
			continue
		}
		if sameMajor {
			if m, ok := major(f); !ok || !curOK || m != curMajor {
				continue
			}
		}
		if best == "" {
			best = f
		} else if c, _ := Compare(f, best); c < 0 {
			best = f
		}
	}
	return best, best != ""
}

// FixFromRanges returns the first fixed version on current's branch from the
// publisher's affected ranges: the exclusive upper bound of the range that
// holds current, provided it lies outside every affected range. "" when no
// range holding current has an exclusive bound, or any needed comparison
// fails. The nearest bound above current is not enough: nginx 1.26.2 sits in
// {1.13.10, <1.31.2}, and the nearer bound 1.30.3 of {1.30.0, <1.30.3} is
// still affected.
func FixFromRanges(current string, ranges []cve.Range) string {
	kept := make([]cve.Range, 0, len(ranges))
	for _, raw := range ranges {
		r := Expand(raw)
		// A ">= X" with no upper bound marks where a branch starts, not where
		// the flaw ends (Atlassian lists one per affected release). An expression
		// Expand cannot read (a strict ">") stays and blocks the target.
		if r != raw && open(r.ToExcl) && open(r.ToIncl) {
			continue
		}
		// An upper bound below the lower one is a build-number scheme
		// (Citrix, Exchange): none of these ranges can be trusted for a target.
		for _, up := range []string{r.ToExcl, r.ToIncl} {
			if c, ok := Compare(up, r.From); !open(up) && !open(r.From) && ok && c < 0 {
				return ""
			}
		}
		kept = append(kept, r)
	}
	to := ""
	for _, r := range kept {
		if in, known := InRange(current, r); in && known && !open(r.ToExcl) {
			if c, ok := Compare(r.ToExcl, to); to == "" || ok && c > 0 {
				to = r.ToExcl
			}
		}
	}
	if to == "" {
		return ""
	}
	for _, r := range kept {
		if in, known := InRange(to, r); in || !known {
			return ""
		}
	}
	return to
}
