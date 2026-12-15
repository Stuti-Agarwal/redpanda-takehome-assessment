// Match: find inventory assets for the extracted vendor/product and test each version against the affected ranges.
// preconditions: compare required preconditions with the asset's deployment notes, giving yes, no or unknown.
// Returns cve.Match; no I/O.

package match

import (
	"strings"

	"cvetriage/internal/cve"
)

// Match answers "does this extraction affect anything we run?".
func Match(inv *Inventory, ext cve.Extraction) cve.Match {
	assets := inv.Lookup(ext.Vendor, ext.Product)
	m := cve.Match{InInventory: len(assets) > 0, Affected: cve.No, PreconditionMet: cve.No}
	if !m.InInventory {
		return m
	}
	for _, a := range assets {
		hit := Hit(a, ext)
		if !inv.vendorAgrees(ext.Vendor, a) {
			hit.MatchedBy = cve.MatchedByNameOnly
		}
		m.Assets = append(m.Assets, hit)
		m.Affected = strongest(m.Affected, hit.Affected)
		if hit.Affected != cve.No {
			m.PreconditionMet = strongest(m.PreconditionMet, hit.Precondition)
		}
	}
	return m
}

// Hit is one asset judged against an extraction: the version against the
// affected ranges, the deployment notes against the preconditions.
func Hit(a Asset, ext cve.Extraction) cve.AssetHit {
	h := cve.AssetHit{
		Name:         a.Name,
		Version:      a.Version,
		Affected:     affected(a.Version, ext.AffectedRanges),
		Precondition: preconditions(ext.Preconditions, a.Notes),
		Package:      a.Package,
		Source:       a.Source,
		Repo:         a.Repo,
		Ecosystem:    a.Ecosystem,
		Dev:          a.Dev,
		// A scanned package matched on its name alone when either side has
		// no vendor to compare ("n/a" is how CVE records say none).
		NameOnly:     a.Package != "" && (a.Vendor == "" || clean(ext.Vendor) == "" || clean(ext.Vendor) == "na"),
		VersionFloor: a.VersionFloor,
	}
	NotBelowFloor(&h)
	return h
}

// NotBelowFloor turns a no into unknown for an asset whose version is only
// the least the build may use: a later version it may run can be affected.
func NotBelowFloor(h *cve.AssetHit) {
	if h.VersionFloor && h.Affected == cve.No {
		h.Affected = cve.Unknown
	}
}

// affected tests one version against every range. No ranges at all means the
// advisory did not say, which is unknown rather than "not affected".
func affected(version string, ranges []cve.Range) cve.Tri {
	if len(ranges) == 0 {
		return cve.Unknown
	}
	result := cve.No
	for _, r := range ranges {
		in, known := InRange(version, r)
		switch {
		case !known:
			result = cve.Unknown
		case in:
			return cve.Yes
		}
	}
	return result
}

// preconditions checks each required condition against an asset's notes.
// One condition known to be absent is enough for "no"; otherwise any
// condition the notes do not mention makes the answer unknown.
func preconditions(required []string, notes map[string]string) cve.Tri {
	result := cve.Yes
	for _, req := range required {
		switch strings.ToLower(strings.TrimSpace(notes[noteKey(req)])) {
		case "yes", "on", "true", "enabled":
		case "no", "off", "false", "disabled":
			return cve.No
		default:
			result = cve.Unknown
		}
	}
	return result
}

// noteKey turns "Active Directory auth enabled" into the snake_case form
// used for keys in the inventory notes.
func noteKey(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_'
	}), "_")
}

// strongest keeps the most alarming of two answers: yes over unknown over no.
func strongest(a, b cve.Tri) cve.Tri {
	if a == cve.Yes || b == cve.Yes {
		return cve.Yes
	}
	if a == cve.Unknown || b == cve.Unknown {
		return cve.Unknown
	}
	return cve.No
}
