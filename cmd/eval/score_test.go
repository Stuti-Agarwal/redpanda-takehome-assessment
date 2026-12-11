// Tests for the scoring in `eval score`: exact and acceptable answers, failed runs, ignored labels and the draft warning.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/triage"
)

func TestScore(t *testing.T) {
	labels := []label{
		{CVEID: "CVE-2026-0001", Lane: "priority", AssetClass: "oss_package", Vendor: "Acme", Product: "Widget.js",
			InInventory: true, Assets: []string{"web"}, Affected: "yes", FixedVersions: []string{"2.0.0", "1.5.1"},
			Priority: "P2", Remediation: "bump", Acceptable: map[string][]string{"priority": {"P2", "P3"}}},
		{CVEID: "CVE-2026-0002", Lane: "standard", AssetClass: "os", InInventory: true, Affected: "unknown",
			Priority: "P3", Remediation: "mitigate"},
		{CVEID: "CVE-2026-0003", Lane: "priority", Priority: "P1"},
		{CVEID: "CVE-2026-0004", Lane: "ignored"},
	}
	got := map[string]outcome{
		// Right on every field but the exact priority: P3 is only acceptable.
		"CVE-2026-0001": {res: cve.Result{CVEID: "CVE-2026-0001", AssetClass: cve.ClassOSSPackage,
			Extraction:  cve.Extraction{Vendor: "acme", Product: "widget js", FixedVersions: []string{"1.5.1", "2.0.0"}},
			Match:       cve.Match{InInventory: true, Assets: []cve.AssetHit{{Name: "web"}}, Affected: cve.Yes},
			Remediation: &cve.Remediation{Action: cve.ActionBump},
			Decision:    cve.Decision{Priority: cve.P3}}},
		// Wrong class, wrong priority, and a fix where none was expected.
		"CVE-2026-0002": {res: cve.Result{CVEID: "CVE-2026-0002", AssetClass: cve.ClassSaaS,
			Match:       cve.Match{InInventory: true, Affected: cve.Unknown},
			Remediation: &cve.Remediation{Action: cve.ActionUpgrade},
			Decision:    cve.Decision{Priority: cve.P1}}},
		"CVE-2026-0003": {err: errors.New("model down")},
	}
	r := score(labels, got)

	if r.scored != 3 {
		t.Fatalf("scored %d labels, want 3: an ignored label is never scored", r.scored)
	}
	want := map[string]int{"asset_class": 1, "vendor": 2, "product": 2, "in_inventory": 2, "assets": 2,
		"affected": 2, "fixed_versions": 2, "priority": 0, "priority (acceptable)": 1, "remediation": 1}
	for _, f := range fields {
		if r.right[f] != want[f] {
			t.Errorf("%s: %d right, want %d", f, r.right[f], want[f])
		}
	}
	for pair, n := range map[[2]string]int{{"P2", "P3"}: 1, {"P3", "P1"}: 1, {"P1", "none"}: 1} {
		if r.confusion[pair] != n {
			t.Errorf("confusion %v = %d, want %d", pair, r.confusion[pair], n)
		}
	}
	var listed []string
	for _, m := range r.mismatches {
		listed = append(listed, m.id[len(m.id)-1:]+":"+m.field)
	}
	if got := strings.Join(listed, " "); got != "2:asset_class 2:priority 2:remediation 3:(all)" {
		t.Errorf("mismatches = %q", got)
	}
}

func TestReportSaysWhenLabelsAreDraft(t *testing.T) {
	var draft, reviewed bytes.Buffer
	report{}.print(&draft, "draft - awaiting owner review")
	report{}.print(&reviewed, statusReviewed)
	if !strings.HasPrefix(draft.String(), "LABELS ARE DRAFT") {
		t.Errorf("a draft report must open with the warning, got %q", draft.String()[:40])
	}
	if strings.Contains(reviewed.String(), "DRAFT") {
		t.Error("a reviewed report must not carry the draft warning")
	}
}

func TestLabelsFileMatchesTheSeedData(t *testing.T) {
	// Every labelled CVE must exist in the recorded data, or a run fails late.
	// This also keeps the projection honest on the two facts the rules use.
	recs := map[string]cve.Record{}
	for _, path := range []string{"../../seed/nvd_demo.json", "../../seed/nvd_sample.json", "../../eval/nvd_eval.json"} {
		list, err := loadRecords(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			recs[r.ID] = r
		}
	}
	// Both label files get the same checks.
	for _, path := range []string{"../../eval/labels.json", "../../eval/labels.fable.json"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var lf labelFile
		if err := json.Unmarshal(b, &lf); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, l := range lf.Labels {
			if _, ok := recs[l.CVEID]; !ok {
				t.Errorf("%s: %s is labelled but not in the seed data", path, l.CVEID)
			}
		}
		// The set must be big enough to quote a number from, and the test
		// split must name scored rows only.
		_, scored, laneOnly, dev, test, err := lf.pick("all")
		if err != nil || scored < minScored || test < 20 || dev+test != scored || test != len(lf.Split.Test) || laneOnly == 0 {
			t.Errorf("%s rows: %d scored, %d lane-only, %d dev, %d test (%d named), err %v", path, scored, laneOnly, dev, test, len(lf.Split.Test), err)
		}
		if rows, _, _, _, _, _ := lf.pick("test"); len(rows) != test {
			t.Errorf("%s: pick(test) = %d rows, want %d", path, len(rows), test)
		}
	}
	if _, _, _, _, _, err := (labelFile{}).pick("train"); err == nil {
		t.Error("an unknown split must be refused")
	}
	if r := recs["CVE-2025-59718"]; !r.Signals.KEV || r.Signals.CVSSScore != 9.8 {
		t.Errorf("CVE-2025-59718: kev=%v cvss=%v, want true and 9.8", r.Signals.KEV, r.Signals.CVSSScore)
	}
	if r := recs["CVE-2026-104883"]; len(r.Affected) != 1 || len(r.Affected[0].Ranges) != 2 {
		t.Errorf("CVE-2026-104883: affected = %+v, want one product with two ranges", r.Affected)
	}
}

func TestAcceptableNamesAreNormalised(t *testing.T) {
	labels := []label{{CVEID: "CVE-2026-0009", Lane: "priority", Product: "Confluence Data Center",
		Acceptable: map[string][]string{"product": {"Confluence Data Center and Server"}}}}
	got := map[string]outcome{"CVE-2026-0009": {res: cve.Result{CVEID: "CVE-2026-0009",
		Extraction: cve.Extraction{Product: "confluence data-center and server"}}}}
	if r := score(labels, got); r.right["product"] != 1 {
		t.Errorf("an acceptable product name written differently was not accepted: %+v", r.mismatches)
	}
}

func TestCostAndModeFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := modelFlags(fs)
	if err := fs.Parse([]string{"-mode", "single", "-price-in", "2", "-price-out", "10"}); err != nil || f.check() != nil {
		t.Fatal(err, f.check())
	}
	// 10 CVEs, 45,000 tokens in and 6,000 out: (0.09 + 0.06) / 10 per CVE, 15.00 per 1,000.
	if got := f.cost(tokens{in: 45000, out: 6000}, 10); got != "15.00" {
		t.Errorf("cost = %s, want 15.00", got)
	}
	fs = flag.NewFlagSet("t", flag.ContinueOnError)
	f = modelFlags(fs)
	_ = fs.Parse([]string{"-mode", "both"})
	if f.check() == nil || f.cost(tokens{in: 1, out: 1}, 1) != "-" {
		t.Error("an unknown mode must be refused, and no price means no cost")
	}
}

func TestSystemOneDeciders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Questions map[string]struct {
				Type string `json:"type"`
			} `json:"questions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/v1/systemone" {
			http.Error(w, `{"error":"wrong path"}`, http.StatusNotFound)
			return
		}
		if req.Questions["priority"].Type == "score" {
			fmt.Fprint(w, `{"answers":{"priority":{"probabilities":{"0":0.1,"1":0.2,"2":0.6,"3":0.1}}}}`)
			return
		}
		fmt.Fprint(w, `{"answers":{"priority":{"choice":"P3"}}}`)
	}))
	defer srv.Close()
	for name, want := range map[string]cve.Priority{"systemone:m": cve.P3, "systemone-score:m": cve.P2, "rules": cve.P4} {
		decide, err := deciderFor(name, srv.URL+"/v1")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decide(context.Background(), "{}", triage.Facts{}); err != nil || got != want {
			t.Errorf("%s: got %q, err %v, want %s", name, got, err, want)
		}
	}
	if _, err := deciderFor("systemone:", ""); err == nil {
		t.Error("a decider with no model name must be refused")
	}
}
