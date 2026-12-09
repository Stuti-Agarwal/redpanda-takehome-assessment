// The test that must fail if validation is removed: a quote absent from the source drops the field and lowers coverage.
// Normalisation cases: whitespace, case, unicode dashes and quotes.
// wrapUntrusted: text containing the delimiter cannot break out.

package triage

import (
	"testing"

	"cvetriage/internal/cve"
)

func TestContainsVersion(t *testing.T) {
	for _, c := range []struct {
		text, v string
		want    bool
	}{
		{"fixed in 5.3.50 and later", "5.3", false},
		{"fixed in 5.3.50 and later", "5.3.50", true},
		{"upgrade to 5.3.", "5.3", true},
		{"upgrade to v5.3, or 6.0", "5.3", true},
		{"versions before 15.3", "5.3", false},
		{"versions before 2.5.3", "5.3", false},
		{"5.3.50 is broken; 5.3 is fine", "5.3", true},
		{"anything", "", false},
	} {
		if got := containsVersion(c.text, c.v); got != c.want {
			t.Errorf("containsVersion(%q, %q) = %v, want %v", c.text, c.v, got, c.want)
		}
	}
}

func TestValidateExtractionEvidence(t *testing.T) {
	sources := []Source{
		{Name: "nvd", Text: "A flaw in Acme Server allows remote code execution."},
		{Name: "advisory", Text: "Acme Server 5.0.0 through 5.3.49 are affected. Upgrade to 5.3.50 to fix the issue."},
	}
	ext := func(fixed string, ev cve.Evidence) cve.Extraction {
		return cve.Extraction{Product: "Acme Server", AttackVector: "network",
			FixedVersions: []string{fixed}, Evidence: []cve.Evidence{ev}}
	}
	good := cve.Evidence{Field: "fixed_versions", Quote: "Upgrade to 5.3.50 to fix the issue.", Source: "advisory"}
	for name, c := range map[string]struct {
		in   cve.Extraction
		kept bool
	}{
		"backed by a quote that names the version":  {ext("5.3.50", good), true},
		"truncated version is not in the source":    {ext("5.3", good), false},
		"quote does not contain the version":        {ext("5.3.50", cve.Evidence{Field: "fixed_versions", Quote: "5.0.0 through 5.3.49 are affected", Source: "advisory"}), false},
		"quote is in another source than the named": {ext("5.3.50", cve.Evidence{Field: "fixed_versions", Quote: good.Quote, Source: "nvd"}), false},
		"source label is not one we gave":           {ext("5.3.50", cve.Evidence{Field: "fixed_versions", Quote: good.Quote, Source: "vendor blog"}), false},
	} {
		clean, coverage, errs := ValidateExtraction(c.in, sources)
		if kept := len(clean.FixedVersions) == 1; kept != c.kept {
			t.Errorf("%s: fixed versions kept = %v, want %v (errors: %v)", name, kept, c.kept, errs)
		}
		if c.kept != (coverage == 1) || c.kept != (len(errs) == 0) {
			t.Errorf("%s: coverage %v, errors %v", name, coverage, errs)
		}
	}
}

// A range whose versions were all rejected has nothing left to back, so a
// valid quote must not count it as covered.
func TestValidateExtractionRejectedRangeIsNotCovered(t *testing.T) {
	sources := []Source{{Name: "advisory", Text: "Acme Server versions before 5.3.50 are affected by this flaw."}}
	_, coverage, _ := ValidateExtraction(cve.Extraction{Product: "Acme Server", AttackVector: "network",
		AffectedRanges: []cve.Range{{ToExcl: "9.9"}},
		Evidence:       []cve.Evidence{{Field: "affected_ranges", Quote: "versions before 5.3.50 are affected", Source: "advisory"}},
	}, sources)
	if coverage != 0 {
		t.Errorf("coverage = %v, want 0", coverage)
	}
}
