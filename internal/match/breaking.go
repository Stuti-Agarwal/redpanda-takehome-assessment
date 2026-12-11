// BreakingByRules: what the version numbers alone say about whether moving a package from one version to another breaks its users.
// Sources, read on 10 December 2026: semver.org 2.0.0 (items 4, 7, 8), the Go Modules Reference ("Major version suffixes"), npm's node-semver README (caret ranges), PEP 440 as kept at packaging.python.org ("Version specifiers").
// A verdict here is a reading of the version contract, never a look at the code.

package match

import (
	"fmt"
	"regexp"
	"strings"

	"cvetriage/internal/cve"
)

// versioned are the ecosystems whose packages are expected to follow
// semantic versioning. PyPI does not require it (PEP 440 only orders
// versions), which the reason says.
var versioned = map[string]bool{"go": true, "npm": true, "pypi": true, "maven": true, "composer": true}

// plain is MAJOR.MINOR.PATCH with nothing after it. Pre-releases, build
// tags, Go pseudo-versions, "+incompatible", PEP 440 epochs and
// distribution revisions are all something else.
var plain = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?$`)

// BreakingByRules returns the verdict and its reasons for moving pkg from
// one version to another.
//
//	no      same major version, 1 or above: the contract promises compatibility
//	likely  a 0.x minor step: below 1.0 nothing is promised
//	yes     a new major version
//	unknown the versions carry no contract we can read
func BreakingByRules(ecosystem, pkg, from, to string) (cve.Breaking, []string) {
	eco := strings.ToLower(ecosystem)
	switch {
	case eco == "":
		return cve.BreakUnknown, []string{"not a package from a registry: the vendor's version numbers promise nothing that can be checked"}
	case !versioned[eco]:
		return cve.BreakUnknown, []string{"a distribution package (" + eco + "): its versions follow the distribution's rules, not semantic versioning"}
	}
	f, t := plain.FindStringSubmatch(from), plain.FindStringSubmatch(to)
	if f == nil || t == nil {
		return cve.BreakUnknown, []string{fmt.Sprintf("%s to %s: not plain MAJOR.MINOR.PATCH versions, so no compatibility rule applies", from, to)}
	}
	if c, ok := Compare(to, from); !ok || c <= 0 {
		return cve.BreakUnknown, []string{fmt.Sprintf("%s is not above %s", to, from)}
	}
	// A year in front is a calendar version: it orders releases and
	// promises nothing.
	if len(f[1]) >= 4 || len(t[1]) >= 4 {
		return cve.BreakUnknown, []string{fmt.Sprintf("%s to %s look like calendar versions, which carry no compatibility promise", from, to)}
	}
	note := ""
	if eco == "pypi" {
		note = " (PyPI does not require semantic versioning; this assumes the project follows it)"
	}
	switch {
	case f[1] != t[1]:
		reasons := []string{fmt.Sprintf("major version %s to %s: a major version is where incompatible changes are released", f[1], t[1]) + note}
		if eco == "go" && t[1] != "0" && t[1] != "1" && !strings.HasPrefix(pkg, "gopkg.in/") {
			reasons = append(reasons, fmt.Sprintf("in Go a new major version is a different module (path ending /v%s): every import of it must be changed", t[1]))
		}
		return cve.BreakYes, reasons
	case f[1] == "0" && f[2] != t[2]:
		return cve.BreakLikely, []string{fmt.Sprintf("0.%s to 0.%s: below 1.0 anything may change, and a 0.x minor step is where projects put breaking changes", f[2], t[2]) + note}
	case f[1] == "0":
		return cve.BreakNo, []string{"a patch step below 1.0: nothing is promised, but package managers and common practice treat it as compatible" + note}
	}
	return cve.BreakNo, []string{"same major version " + f[1] + ": the version contract promises backward compatibility" + note}
}
