// Remediate: plain-code fix suggestion from the current version and the fixed versions.
// Cases: non-breaking bump (same major), breaking bump, vendor upgrade, upgrade to an uncomparable fix, mitigate, or nil.
// smallestFixAbove picks the lowest fixed version above the current one.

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
			return &cve.Remediation{Action: cve.ActionBump, From: current, To: to, Breaking: false}
		}
		if to, ok := smallestFixAbove(current, ext.FixedVersions, false); ok {
			return &cve.Remediation{Action: cve.ActionBump, From: current, To: to, Breaking: true}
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
