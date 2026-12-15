package match

import (
	"testing"

	"cvetriage/internal/cve"
)

func TestExpand(t *testing.T) {
	for _, c := range []struct {
		in, want cve.Range
	}{
		{cve.Range{From: ">= 5.0.0, < 5.3.50"}, cve.Range{From: "5.0.0", ToExcl: "5.3.50"}},
		{cve.Range{From: "<= 2.11.0"}, cve.Range{ToIncl: "2.11.0"}},
		{cve.Range{From: "= 1.4"}, cve.Range{From: "1.4", ToIncl: "1.4"}},
		{cve.Range{From: "5.0.0", ToExcl: "5.3.50"}, cve.Range{From: "5.0.0", ToExcl: "5.3.50"}},
		// A strict lower bound cannot be represented: left alone, so InRange says "not known".
		{cve.Range{From: "> 1.0"}, cve.Range{From: "> 1.0"}},
	} {
		if got := Expand(c.in); got != c.want {
			t.Errorf("Expand(%+v) = %+v, want %+v", c.in, got, c.want)
		}
	}
	if in, known := InRange("5.3.49", cve.Range{From: ">= 5.0.0, < 5.3.50"}); !in || !known {
		t.Errorf("5.3.49 should be inside the expression range")
	}
	if in, known := InRange("5.3.50", cve.Range{From: ">= 5.0.0, < 5.3.50"}); in || !known {
		t.Errorf("5.3.50 should be outside the expression range")
	}
	if _, known := InRange("1.5", cve.Range{From: "> 1.0"}); known {
		t.Errorf("an unrepresentable expression must be reported as not known")
	}
}

func TestRemediateUncomparableFix(t *testing.T) {
	m := cve.Match{InInventory: true, Affected: cve.Unknown, Assets: []cve.AssetHit{{Version: "9.1.2", Affected: cve.Unknown}}}
	got := Remediate(m, cve.Extraction{FixedVersions: []string{"2024.10-hotfix", "R81.20"}}, cve.ClassVendorProduct)
	if got.Action != cve.ActionUpgrade || got.To != "2024.10-hotfix" {
		t.Errorf("got %+v, want upgrade to the first listed fix", got)
	}
	// A comparable fix that is not above the current version is not an upgrade.
	got = Remediate(m, cve.Extraction{FixedVersions: []string{"9.0.0"}}, cve.ClassVendorProduct)
	if got.Action != cve.ActionMitigate {
		t.Errorf("got %+v, want mitigate", got)
	}
}
