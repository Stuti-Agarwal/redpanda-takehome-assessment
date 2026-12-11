package match

import (
	"strings"
	"testing"

	"cvetriage/internal/cve"
)

func TestBreakingByRules(t *testing.T) {
	for name, c := range map[string]struct {
		eco, pkg, from, to string
		want               cve.Breaking
		reason             string // must appear in the reasons
	}{
		"same major":                 {"npm", "next", "14.1.0", "14.1.1", cve.BreakNo, "same major version 14"},
		"minor step, 1 or above":     {"npm", "next", "14.1.0", "14.2.0", cve.BreakNo, "same major"},
		"two-part versions":          {"pypi", "pyyaml", "5.3.1", "5.4", cve.BreakNo, "PyPI does not require"},
		"new major":                  {"npm", "express", "4.18.2", "5.0.0", cve.BreakYes, "major version 4 to 5"},
		"0.x to 1":                   {"npm", "axios", "0.21.1", "1.0.0", cve.BreakYes, "major version 0 to 1"},
		"Go: new major, new path":    {"go", "github.com/acme/lib", "v1.4.2", "v2.0.0", cve.BreakYes, "path ending /v2"},
		"Go: v0 to v1 keeps path":    {"go", "github.com/acme/lib", "0.9.0", "1.0.0", cve.BreakYes, "major version 0 to 1"},
		"Go: gopkg.in has its own":   {"go", "gopkg.in/yaml.v2", "2.4.0", "3.0.0", cve.BreakYes, "major version 2 to 3"},
		"0.x minor step":             {"go", "golang.org/x/text", "0.3.5", "0.4.0", cve.BreakLikely, "below 1.0 anything may change"},
		"0.x patch step":             {"go", "golang.org/x/text", "0.3.5", "0.3.7", cve.BreakNo, "patch step below 1.0"},
		"pre-release":                {"npm", "next", "14.1.0", "14.2.0-canary.1", cve.BreakUnknown, "not plain"},
		"Go pseudo-version":          {"go", "x", "0.0.0-20210101000000-abcdef123456", "0.1.0", cve.BreakUnknown, "not plain"},
		"Go +incompatible":           {"go", "x", "1.0.0", "2.0.0+incompatible", cve.BreakUnknown, "not plain"},
		"PEP 440 epoch":              {"pypi", "x", "1!1.0", "1!2.0", cve.BreakUnknown, "not plain"},
		"calendar version":           {"pypi", "certifi", "2023.7.22", "2024.2.2", cve.BreakUnknown, "calendar"},
		"not an upgrade":             {"npm", "x", "2.0.0", "1.9.0", cve.BreakUnknown, "not above"},
		"image package (Alpine)":     {"apk", "apk-tools", "2.12.5-r1", "2.12.6-r0", cve.BreakUnknown, "distribution package"},
		"image package, plain shape": {"deb", "tzdata", "1.2.3", "1.2.4", cve.BreakUnknown, "distribution package"},
		"declared appliance":         {"", "", "7.4.4", "7.4.9", cve.BreakUnknown, "not a package from a registry"},
	} {
		got, reasons := BreakingByRules(c.eco, c.pkg, c.from, c.to)
		if got != c.want || !strings.Contains(strings.Join(reasons, "; "), c.reason) {
			t.Errorf("%s: %s %v, want %s with %q", name, got, reasons, c.want, c.reason)
		}
	}
	// Go's extra reason is only for Go, and only from v2 on.
	for _, c := range [][4]string{{"npm", "x", "1.0.0", "2.0.0"}, {"go", "x", "0.9.0", "1.0.0"}, {"go", "gopkg.in/yaml.v2", "2.4.0", "3.0.0"}} {
		if _, reasons := BreakingByRules(c[0], c[1], c[2], c[3]); len(reasons) != 1 {
			t.Errorf("%v: %v", c, reasons)
		}
	}
}
