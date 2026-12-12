// Version and range tables, including unparseable input giving unknown.
// Match with multiple assets and preconditions in all three states.
// Remediation table covering all five cases.

package match

import (
	"testing"

	"cvetriage/internal/cve"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.2.3", "1.2.3", 0, true},
		{"1.2", "1.2.0", 0, true},
		{"v1.2.3", "1.2.3", 0, true},
		{"1.10.0", "1.9.0", 1, true}, // numeric, not text, order
		{"2.0", "10.0", -1, true},
		{"5.3.49", "5.3.50", -1, true},
		{"1.0.0-rc1", "1.0.0", 0, false},
		{"0.13.2", "0.14.4-rc.1", -1, true}, // the numbers differ, so the suffix does not matter
		{"0.14.4-rc.1", "0.14.4-rc.1", 0, true},
		{"0.14.4-rc.1", "0.14.4-rc.2", 0, false},
		{"1.2-3", "1.2", 0, false}, // a Debian revision is above, a pre-release below: unknown
		{"2024.10-hotfix", "9.1", 1, true},
		{"build-7", "9.1", 0, false},
		{"", "1.0", 0, false},
		{"1..2", "1.2", 0, false},
	} {
		got, ok := Compare(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

func TestInRange(t *testing.T) {
	for _, c := range []struct {
		v         string
		r         cve.Range
		in, known bool
	}{
		{"5.3.10", cve.Range{From: "5.0.0", ToExcl: "5.3.50"}, true, true},
		{"5.0.0", cve.Range{From: "5.0.0", ToExcl: "5.3.50"}, true, true},   // lower bound is inclusive
		{"5.3.50", cve.Range{From: "5.0.0", ToExcl: "5.3.50"}, false, true}, // upper bound is exclusive
		{"5.3.50", cve.Range{ToIncl: "5.3.50"}, true, true},
		{"5.3.51", cve.Range{ToIncl: "5.3.50"}, false, true},
		{"4.9", cve.Range{From: "5.0.0"}, false, true},
		{"9.9", cve.Range{}, true, true}, // no bounds: every version
		{"9.9", cve.Range{From: "0", ToExcl: "*"}, true, true},
		{"1.0-beta", cve.Range{From: "0.9"}, true, true},
		{"1.0-beta", cve.Range{From: "1.0"}, false, false},
		{"1.0", cve.Range{ToExcl: "build-77"}, false, false},
	} {
		in, known := InRange(c.v, c.r)
		if in != c.in || known != c.known {
			t.Errorf("InRange(%q, %+v) = %v, %v; want %v, %v", c.v, c.r, in, known, c.in, c.known)
		}
	}
}

func testInventory(t *testing.T) *Inventory {
	t.Helper()
	inv, err := New([]Asset{
		{Name: "billing-api", Vendor: "Acme", Product: "Acme Server", Version: "5.3.10", Notes: map[string]string{"ldap_auth_enabled": "yes", "internet_facing": "no"}},
		{Name: "intranet", Vendor: "Acme", Product: "Acme Server", Version: "5.4.0"},
		{Name: "web", Vendor: "", Product: "left-pad", Version: "1.2.0"},
		{Name: "build-box", Vendor: "Octopus Deploy", Product: "Octopus Server", Version: "2024.3-lts"},
	}, map[string]string{"Acme Corporation": "acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func TestInventoryLookup(t *testing.T) {
	inv := testInventory(t)
	for _, c := range []struct {
		vendor, product string
		want            int
	}{
		{"Acme", "Acme Server", 2},
		{"ACME", "acme-server", 2},             // case and punctuation
		{"Acme Corporation", "Acme Server", 2}, // alias table
		{"n/a", "Acme Server", 2},              // "n/a" is no vendor, not a mismatch
		{"", "left-pad", 1},
		{"Initech", "Acme Server", 2}, // another vendor name for the product: Spring Framework under "Spring" and under "VMware", Debian's redis
		{"Initech", "left-pad", 1},
		{"Acme", "Acme Client", 0},
	} {
		if got := len(inv.Lookup(c.vendor, c.product)); got != c.want {
			t.Errorf("Lookup(%q, %q) found %d, want %d", c.vendor, c.product, got, c.want)
		}
	}
	if !inv.HasVendor("acme corporation") || inv.HasVendor("Initech") {
		t.Error("HasVendor")
	}
	if _, err := New([]Asset{{Name: "x"}}, nil, nil); err == nil {
		t.Error("an asset without a product must be rejected")
	}
}

func TestMatch(t *testing.T) {
	inv := testInventory(t)
	before := []cve.Range{{From: "5.0.0", ToExcl: "5.3.50"}}
	for name, c := range map[string]struct {
		ext              cve.Extraction
		in               bool
		affected, precon cve.Tri
	}{
		"not in inventory":              {cve.Extraction{Product: "Other Thing", AffectedRanges: before}, false, cve.No, cve.No},
		"one of two assets affected":    {cve.Extraction{Vendor: "Acme", Product: "Acme Server", AffectedRanges: before}, true, cve.Yes, cve.Yes},
		"no asset in range":             {cve.Extraction{Product: "Acme Server", AffectedRanges: []cve.Range{{ToExcl: "5.0.0"}}}, true, cve.No, cve.No},
		"no ranges stated":              {cve.Extraction{Product: "Acme Server"}, true, cve.Unknown, cve.Yes},
		"our version is not comparable": {cve.Extraction{Product: "Octopus Server", AffectedRanges: []cve.Range{{ToExcl: "2024.3"}}}, true, cve.Unknown, cve.Yes},
		"precondition holds":            {cve.Extraction{Product: "Acme Server", AffectedRanges: before, Preconditions: []string{"LDAP auth enabled"}}, true, cve.Yes, cve.Yes},
		"precondition known absent":     {cve.Extraction{Product: "Acme Server", AffectedRanges: before, Preconditions: []string{"ldap_auth_enabled", "internet-facing"}}, true, cve.Yes, cve.No},
		"precondition not in notes":     {cve.Extraction{Product: "Acme Server", AffectedRanges: before, Preconditions: []string{"debug_mode"}}, true, cve.Yes, cve.Unknown},
	} {
		m := Match(inv, c.ext)
		if m.InInventory != c.in || m.Affected != c.affected || m.PreconditionMet != c.precon {
			t.Errorf("%s: got in=%v affected=%s precondition=%s; want %v %s %s", name, m.InInventory, m.Affected, m.PreconditionMet, c.in, c.affected, c.precon)
		}
	}
	// Each asset is reported with its own answer.
	m := Match(inv, cve.Extraction{Product: "Acme Server", AffectedRanges: before})
	if len(m.Assets) != 2 || m.Assets[0].Affected != cve.Yes || m.Assets[1].Affected != cve.No {
		t.Errorf("per-asset answers: %+v", m.Assets)
	}
}

func TestRemediate(t *testing.T) {
	hit := func(version string) cve.Match {
		return cve.Match{InInventory: true, Affected: cve.Yes, Assets: []cve.AssetHit{{Version: version, Affected: cve.Yes}}}
	}
	for name, c := range map[string]struct {
		m     cve.Match
		fixed []string
		class cve.AssetClass
		want  *cve.Remediation
	}{
		"non-breaking bump picks the lowest fix in the same major": {hit("1.2.0"), []string{"2.0.1", "1.2.5", "1.3.0"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionBump, From: "1.2.0", To: "1.2.5"}},
		"breaking bump when the only fix is a new major": {hit("1.2.0"), []string{"2.0.1"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionBump, From: "1.2.0", To: "2.0.1", Breaking: true}},
		"vendor product is upgraded, never bumped": {hit("5.3.10"), []string{"6.0.0", "5.3.50"}, cve.ClassVendorProduct,
			&cve.Remediation{Action: cve.ActionUpgrade, From: "5.3.10", To: "5.3.50"}},
		"no fixed version: mitigate": {hit("5.3.10"), nil, cve.ClassVendorProduct,
			&cve.Remediation{Action: cve.ActionMitigate, From: "5.3.10", Workaround: "disable the plugin"}},
		"fix is not above what we run: mitigate": {hit("5.3.10"), []string{"5.2.0"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionMitigate, From: "5.3.10", Workaround: "disable the plugin"}},
		"a release candidate is the only fix: a same-major bump": {hit("0.13.2"), []string{"0.14.4-rc.1"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionBump, From: "0.13.2", To: "0.14.4-rc.1"}},
		"fix cannot be compared: upgrade to the first listed": {hit("5.3.10"), []string{"hotfix-2024"}, cve.ClassVendorProduct,
			&cve.Remediation{Action: cve.ActionUpgrade, From: "5.3.10", To: "hotfix-2024", Workaround: "disable the plugin"}},
		"not in inventory: nothing":              {cve.Match{}, []string{"9.9"}, cve.ClassOSSPackage, nil},
		"in inventory but not affected: nothing": {cve.Match{InInventory: true, Affected: cve.No}, []string{"9.9"}, cve.ClassOSSPackage, nil},
	} {
		got := Remediate(c.m, cve.Extraction{FixedVersions: c.fixed, Mitigation: "disable the plugin"}, c.class)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}

// A product listed under two vendors: the vendor decides when it agrees
// with one of them, and only then.
func TestLookupPrefersTheAgreeingVendor(t *testing.T) {
	inv, err := New([]Asset{
		{Name: "a", Vendor: "Acme", Product: "Server", Version: "1.0"},
		{Name: "b", Vendor: "Initech", Product: "Server", Version: "2.0"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Lookup("Initech", "Server"); len(got) != 1 || got[0].Name != "b" {
		t.Errorf("agreeing vendor: %+v", got)
	}
	if got := inv.Lookup("Globex", "Server"); len(got) != 2 {
		t.Errorf("no agreeing vendor: found %d, want both", len(got))
	}
}

// A known other name for the vendor (an alias, or a distribution that
// repackages the product) is a vendor match; any other vendor still
// matches by product name, marked name-only.
func TestKnownVendorNamesAreNotNameOnly(t *testing.T) {
	inv, err := New([]Asset{
		{Name: "billing-svc", Vendor: "VMware", Product: "Spring Framework", Version: "6.1.6"},
		{Name: "redis-cache", Vendor: "Redis", Product: "Redis", Version: "7.2.5"},
	}, map[string]string{"spring": "vmware"}, []string{"Debian"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		vendor, product, matchedBy string
	}{
		{"Spring", "Spring Framework", ""},
		{"Debian", "redis", ""},
		{"Initech", "redis", cve.MatchedByNameOnly},
	} {
		m := Match(inv, cve.Extraction{Vendor: c.vendor, Product: c.product, AffectedRanges: []cve.Range{{ToIncl: "9.0"}}})
		if len(m.Assets) != 1 || m.Assets[0].MatchedBy != c.matchedBy || m.Affected != cve.Yes {
			t.Errorf("%s %s: %+v, want one affected asset matched by %q", c.vendor, c.product, m, c.matchedBy)
		}
	}
	if inv.HasVendor("Debian") {
		t.Error("a repackager is not a vendor we buy from")
	}
}

// The shipped inventory file carries the alias and the repackager list, so
// the two real rows match fully once the file is loaded.
func TestSeedInventoryKnowsSpringAndDebian(t *testing.T) {
	inv, err := Load("../../seed/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"Spring", "Spring Framework"}, {"Debian", "redis"}} {
		m := Match(inv, cve.Extraction{Vendor: c[0], Product: c[1]})
		if len(m.Assets) == 0 || m.Assets[0].MatchedBy != "" {
			t.Errorf("%s %s: %+v, want a full match", c[0], c[1], m.Assets)
		}
	}
}
