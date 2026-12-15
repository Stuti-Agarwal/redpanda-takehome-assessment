// Tests for ParseRecord validation and enum parsing with messy casing and whitespace.
// InputHash is stable across field order and changes when a relevant field or the score band changes.
// Clamp table: every priority against every floor and ceiling.

package cve

import (
	"strings"
	"testing"
)

func TestParseRecord(t *testing.T) {
	good := `{"id":"CVE-2026-12345","description":"A flaw.","version":7}`
	rec, err := ParseRecord([]byte(good))
	if err != nil || rec.ID != "CVE-2026-12345" || rec.Version != 7 {
		t.Fatalf("good record: %+v, %v", rec, err)
	}
	for name, in := range map[string]string{
		"not json":         `{"id":`,
		"bad id":           `{"id":"CVE-26-1","description":"x"}`,
		"id with a suffix": `{"id":"CVE-2026-12345; DROP","description":"x"}`,
		"blank text":       `{"id":"CVE-2026-12345","description":"  "}`,
		"negative version": `{"id":"CVE-2026-12345","description":"x","version":-1}`,
	} {
		if _, err := ParseRecord([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Every problem is reported, not only the first.
	_, err = ParseRecord([]byte(`{"id":"nope","description":"","version":-1}`))
	for _, want := range []string{"invalid cve id", "empty description", "negative version"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not mention %q", err, want)
		}
	}
}

func TestParseEnums(t *testing.T) {
	for in, want := range map[string]AssetClass{
		"vendor_product": ClassVendorProduct, " Vendor Product ": ClassVendorProduct,
		"OSS-Package": ClassOSSPackage, "HOBBY_PROJECT": ClassHobbyProject, "os": ClassOS,
	} {
		if got, err := ParseAssetClass(in); err != nil || got != want {
			t.Errorf("ParseAssetClass(%q) = %q, %v", in, got, err)
		}
	}
	if got, err := ParseAssetClass("firmware"); err == nil || got != ClassUnknown {
		t.Errorf("unknown class: got %q, %v", got, err)
	}
	for in, want := range map[string]Priority{"P1": P1, " p2 ": P2, "p4": P4} {
		if got, err := ParsePriority(in); err != nil || got != want {
			t.Errorf("ParsePriority(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "P0", "P5", "high", "1"} {
		if _, err := ParsePriority(in); err == nil {
			t.Errorf("ParsePriority(%q) accepted", in)
		}
	}
}

func TestInputHash(t *testing.T) {
	base := Record{ID: "CVE-2026-12345", Description: "A flaw.",
		References: []Reference{{URL: "https://a.example/1"}, {URL: "https://b.example/2"}},
		Affected:   []Affected{{Vendor: "Acme", Product: "Server"}}}
	h := base.InputHash(false)

	same := base
	same.References = []Reference{base.References[1], base.References[0]} // order only
	same.LastModified, same.Version = "2026-12-01", 99                    // not decision inputs
	same.Signals.CVSSScore, same.Signals.EPSS = 6.9, 0.09                 // still the lowest score band
	if same.InputHash(false) != h {
		t.Error("hash changed for reference order or fields that do not affect the decision")
	}

	// NVD adds CVSS 9.8 to a CVE first seen with none: the fallback moves
	// from P4 to P2, so the stored result must not count as current.
	scored := base
	scored.Signals.CVSSScore = 9.8
	if scored.InputHash(false) == h {
		t.Error("hash did not change when CVSS moved the record to a higher score band")
	}
	// EPSS drift inside one band does not re-run the model.
	drift := scored
	drift.Signals.EPSS = 0.3
	if drift.InputHash(false) != scored.InputHash(false) {
		t.Error("hash changed for EPSS drift inside a score band")
	}

	changed := map[string]Record{}
	r := base
	r.Description = "A different flaw."
	changed["description"] = r
	r = base
	r.References = base.References[:1]
	changed["references"] = r
	r = base
	r.Affected = []Affected{{Vendor: "Acme", Product: "Client"}}
	changed["affected"] = r
	r = base
	r.Reason = "kev_added"
	changed["reason"] = r
	r = base
	r.Signals.EPSSUnavailable = true // decided with EPSS unknown, so EPSS coming back must re-run it
	changed["epss_unavailable"] = r
	for name, rec := range changed {
		if rec.InputHash(false) == h {
			t.Errorf("hash did not change with %s", name)
		}
	}
	if base.InputHash(true) == h {
		t.Error("hash did not change when the CVE became known-exploited")
	}
}

func TestClamp(t *testing.T) {
	all := []Priority{P1, P2, P3, P4}
	for hi, highest := range all {
		for lo := hi; lo < len(all); lo++ {
			lowest := all[lo]
			for i, p := range all {
				want := p
				if i < hi {
					want = highest
				}
				if i > lo {
					want = lowest
				}
				if got := p.Clamp(highest, lowest); got != want {
					t.Errorf("%s.Clamp(%s, %s) = %s, want %s", p, highest, lowest, got, want)
				}
			}
			if got := Priority("urgent").Clamp(highest, lowest); got != lowest {
				t.Errorf("invalid priority clamps to %s, want %s", got, lowest)
			}
		}
	}
}
