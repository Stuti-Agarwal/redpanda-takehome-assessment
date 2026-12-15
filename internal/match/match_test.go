// Version and range tables, including unparseable input giving unknown.
// Match with multiple assets and preconditions in all three states.
// Remediation table covering all five cases.

package match

import (
	"reflect"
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
		{"20.10.7+incompatible", "25.0.2+incompatible", -1, true}, // build metadata never orders (semver §10)
		{"1.0.0+build.1", "1.0.0", 0, true},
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
	}, map[string]string{"Acme Corporation": "acme"})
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
	if _, err := New([]Asset{{Name: "x"}}, nil); err == nil {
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
			&cve.Remediation{Action: cve.ActionBump, From: "1.2.0", To: "2.0.1"}},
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
		"the release beats its own candidate": {hit("1.2.3"), []string{"1.2.4-rc1", "1.2.4"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionBump, From: "1.2.3", To: "1.2.4"}},
		"a Go +incompatible fix compares": {hit("20.10.7"), []string{"20.10.11+incompatible"}, cve.ClassOSSPackage,
			&cve.Remediation{Action: cve.ActionBump, From: "20.10.7", To: "20.10.11+incompatible"}},
		"not in inventory: nothing":              {cve.Match{}, []string{"9.9"}, cve.ClassOSSPackage, nil},
		"in inventory but not affected: nothing": {cve.Match{InInventory: true, Affected: cve.No}, []string{"9.9"}, cve.ClassOSSPackage, nil},
	} {
		got := Remediate(c.m, cve.Extraction{FixedVersions: c.fixed, Mitigation: "disable the plugin"}, c.class)
		if (got == nil) != (c.want == nil) || (got != nil && !reflect.DeepEqual(*got, *c.want)) {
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
	}, nil)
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

// The advisory names the product by its leading words: dev row
// CVE-2026-59310 calls vcenter-01's "vCenter Server" "vCenter", and was
// published as not in inventory. The same vendor is required.
func TestLookupByLeadingWords(t *testing.T) {
	inv, err := Load("../../seed/infrastructure.json")
	if err != nil {
		t.Fatal(err)
	}
	m := Match(inv, cve.Extraction{Vendor: "VMware", Product: "vCenter"})
	if len(m.Assets) != 1 || m.Assets[0].Name != "vcenter-01" || m.Assets[0].MatchedBy != "" {
		t.Errorf("vCenter: %+v, want a full match on vcenter-01", m.Assets)
	}
	for _, c := range []struct{ vendor, product string }{
		{"Broadcom", "vCenter"}, // another vendor
		{"", "vCenter"},         // no vendor to compare
		{"n/a", "vCenter"},
		{"VMware", "vCenter Server Appliance"}, // more words than ours, not fewer
		{"VMware", "Server"},                   // a later word, not a leading one
	} {
		if got := inv.Lookup(c.vendor, c.product); len(got) != 0 {
			t.Errorf("Lookup(%q, %q) = %+v, want none", c.vendor, c.product, got)
		}
	}
}

// The shipped alias table: the publisher's name for a product we run under
// another name gives a full match, and a neighbouring release does not.
func TestShippedProductAliases(t *testing.T) {
	inv, err := Load("../../seed/infrastructure.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ vendor, product, asset string }{
		{"Grafana", "Grafana OSS", "grafana-ops"},
		{"Red Hat", "Red Hat Ansible Automation Platform 2.5 for RHEL 8", "aap-controller"},
		{"Red Hat", "Red Hat Ansible Automation Platform 2.5 for RHEL 9", "aap-controller"},
	} {
		m := Match(inv, cve.Extraction{Vendor: c.vendor, Product: c.product})
		if len(m.Assets) != 1 || m.Assets[0].Name != c.asset || m.Assets[0].MatchedBy != "" {
			t.Errorf("%s: %+v, want a full match on %s", c.product, m.Assets, c.asset)
		}
	}
	if m := Match(inv, cve.Extraction{Vendor: "Red Hat", Product: "Red Hat Ansible Automation Platform 2.6 for RHEL 9"}); m.InInventory {
		t.Errorf("2.6 matched %+v; we run 2.5", m.Assets)
	}
}

// The rows are the publisher ranges of real records, as publisherRanges
// passes them on (unaffected entries already dropped).
func TestFixFromRanges(t *testing.T) {
	x := func(from, to string) cve.Range { return cve.Range{From: from, ToExcl: to} }
	gitlab110264 := []cve.Range{x("7.0", "18.11.13"), x("19.0", "19.0.10"), x("19.1", "19.1.9"), x("19.2", "19.2.9"), x("19.3", "19.3.6"), x("19.4", "19.4.3"), x("19.5", "19.5.1")}
	nginx48142 := []cve.Range{x("1.13.10", "1.31.2"), x("1.30.0", "1.30.3")}
	for name, c := range map[string]struct {
		current string
		ranges  []cve.Range
		want    string
	}{
		"gitlab CVE-2026-110264: the range holding 17.3.2":                   {"17.3.2", gitlab110264, "18.11.13"},
		"gitlab CVE-2026-110264: another branch's own fix":                   {"19.1.2", gitlab110264, "19.1.9"},
		"gitlab CVE-2026-100104":                                             {"17.3.2", []cve.Range{x("10.3", "19.2.8"), x("19.3", "19.3.5"), x("19.4", "19.4.2")}, "19.2.8"},
		"redis CVE-2026-66373, upper bound only":                             {"7.2.5", []cve.Range{x("0", "8.8.0")}, "8.8.0"},
		"MISP CVE-2026-146813":                                               {"2.5.10", []cve.Range{x("0", "2.5.54")}, "2.5.54"},
		"nginx CVE-2026-42055: not the nearer 1.30.3":                        {"1.26.2", []cve.Range{x("1.13.10", "1.31.2"), x("1.30.2", "1.30.3")}, "1.31.2"},
		"nginx CVE-2026-48142: in two ranges, the higher bound":              {"1.30.1", nginx48142, "1.31.2"},
		"nginx CVE-2026-48142, ranges reversed":                              {"1.30.1", []cve.Range{nginx48142[1], nginx48142[0]}, "1.31.2"},
		"Spring CVE-2026-41840: a bound that is no release is still a floor": {"7.0.5", []cve.Range{x("7.0.0", "7.0.7.1"), x("6.2.0", "6.2.18.1")}, "7.0.7.1"},
		"gogs: the bound, though the fix shipped as 0.14.4-rc.1":             {"0.13.2", []cve.Range{x("", "0.14.4")}, "0.14.4"},
		"Atlassian CVE-2023-22527: open \">=\" branch starts are dropped":    {"8.3.0", []cve.Range{{From: ">= 8.0.0"}, {From: ">= 8.3.0"}, x("8.0.0", "8.5.4")}, "8.5.4"},
		"bound still inside another range: none":                             {"1.5", []cve.Range{x("0", "2.0"), x("1.9", "2.1")}, ""},
		"every later version affected: none":                                 {"1.0", []cve.Range{x("0", "1.2"), {From: "1.2", ToExcl: "*"}}, ""},
		"an open \">= X\" from the bound on: none":                           {"1.0", []cve.Range{x("0", "1.2"), {From: ">= 1.2"}}, ""},
		"an open \">= X\" a closed range ends above is set aside":            {"1.0", []cve.Range{x("0", "1.2"), {From: ">= 1.1"}}, "1.2"},
		"an expression that cannot be read blocks the target":                {"1.30.1", []cve.Range{x("1.13.10", "1.31.2"), {From: "> 1.31.1"}}, ""},
		"Fortinet: inclusive upper bounds only":                              {"7.4.1", []cve.Range{{From: "7.4.0", ToIncl: "7.4.2"}, {From: "7.2.0", ToIncl: "7.2.6"}}, ""},
		"Citrix CVE-2023-4966: build numbers":                                {"14.1", []cve.Range{x("14.1", "8.50"), x("13.1", "49.15")}, ""},
		"Exchange CVE-2021-26855: one range runs backwards":                  {"15.2.300", []cve.Range{x("15.02.0", "15.02.0221.018"), x("15.02.0", "15.01.1979.006"), x("15.02.0", "15.02.0397.011")}, ""},
		"Red Hat NEVRA": {"1.20.1-10.el9", []cve.Range{x("0", "2:1.20.1-28.el9_8.4")}, ""},
		"MISP CVE-2026-999001: \"0unspecified\" does not compare": {"2.5.10", []cve.Range{x("0unspecified", "2.5.54")}, ""},
		"pre-releases that do not compare":                        {"0.14.4-beta.2", []cve.Range{x("0", "0.14.4-rc.1")}, ""},
		"Django CVE-2026-15307: branch 4.2 not listed":            {"4.2.11", []cve.Range{x("6.0", "6.0.8"), x("5.2", "5.2.17")}, ""},
		"no ranges": {"1.0", nil, ""},
	} {
		if got := FixFromRanges(c.current, c.ranges); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
