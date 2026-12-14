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
	"path/filepath"
	"slices"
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

func TestAccuracyNeedsEnoughScoredRows(t *testing.T) {
	// The bar is on the rows this run scores, not on the whole file: a
	// -split or -only run below it prints no accuracy.
	for _, n := range []int{minScored - 1, minScored} {
		var out bytes.Buffer
		r := report{scored: n, right: map[string]int{}}
		r.withhold(&out)
		if withheld := r.right == nil; withheld != (n < minScored) {
			t.Errorf("%d rows: withheld=%v, out %q", n, withheld, out.String())
		}
	}
}

func TestScoreCountsTheRowsItRuns(t *testing.T) {
	// The label file clears the bar; a one-row -only run must not.
	id := "CVE-2021-26855"
	saved := filepath.Join(t.TempDir(), "saved.json")
	b, _ := json.Marshal(map[string]cve.Result{id: {CVEID: id}})
	if err := os.WriteFile(saved, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runScore(context.Background(), []string{"-model", "m", "-labels", "../../eval/labels.json", "-samples", testSamples,
		"-inventory", "../../seed/infrastructure.json", "-load", saved, "-only", id}, &out)
	if err != nil || !strings.Contains(out.String(), "NO ACCURACY PRINTED: this run scores 1 rows") {
		t.Errorf("err %v, out %q", err, out.String())
	}
}

func TestPublishedAccuracyNeedsEnoughRows(t *testing.T) {
	// The published subset is held to the headline's bar: 49 published rows
	// print no accuracy even when the whole run cleared it.
	for _, n := range []int{minScored - 1, minScored} {
		var published []label
		got := map[string]outcome{}
		for i := range n {
			id := fmt.Sprintf("CVE-2026-%04d", i)
			published = append(published, label{CVEID: id, Lane: "priority", Priority: "P2"})
			got[id] = outcome{res: cve.Result{CVEID: id, Status: cve.StatusPublished, Decision: cve.Decision{Priority: cve.P2}}}
		}
		var out bytes.Buffer
		printPublished(&out, report{scored: 60, right: map[string]int{}}, published, got)
		if printed := strings.Contains(out.String(), "%"); printed != (n >= minScored) || !strings.Contains(out.String(), "published rows only") {
			t.Errorf("%d published rows: printed=%v, out %q", n, printed, out.String())
		}
	}
}

func TestLabelsFileMatchesTheSeedData(t *testing.T) {
	// Every labelled CVE must exist in the recorded data, or a run fails late.
	// This also keeps the projection honest on the two facts the rules use.
	recs := seedRecords(t)
	// A remediation the pipeline can never emit (a typo) would quietly score as wrong.
	actions := []string{string(cve.ActionBump), string(cve.ActionUpgrade), string(cve.ActionMitigate), string(cve.ActionCodeChanges), "none"}
	// Both label files get the same checks.
	for _, path := range []string{"../../eval/labels.json", "../../eval/labels.fable.json"} {
		lf, err := readLabels(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lf.Labels {
			if _, ok := recs[l.CVEID]; !ok {
				t.Errorf("%s: %s is labelled but not in the seed data", path, l.CVEID)
			}
			if l.Lane == "ignored" {
				continue
			}
			for _, a := range append([]string{l.Remediation}, l.Acceptable["remediation"]...) {
				if !slices.Contains(actions, a) {
					t.Errorf("%s: %s remediation %q is not an action", path, l.CVEID, a)
				}
			}
		}
		// Each split must be big enough to quote a number from on its own, and
		// the test split must name scored rows only.
		_, scored, laneOnly, dev, test, err := lf.pick("all")
		if err != nil || dev < minScored || test < minScored || dev+test != scored || test != len(lf.Split.Test) || laneOnly == 0 {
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

// testSamples is defaultSamples from this package's directory.
var testSamples = "../../" + strings.ReplaceAll(defaultSamples, ",", ",../../")

// seedRecords loads every recorded NVD record `eval score` reads by default.
func seedRecords(t *testing.T) map[string]cve.Record {
	t.Helper()
	recs, err := readRecords(testSamples)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// offSplit lists every scored row whose place in list differs from the rule,
// and every listed id that is not a scored row.
func offSplit(labels []label, list []string, kev map[string]bool) []string {
	rule := testSplit(labels, kev)
	where := func(in []string, id string) string {
		if slices.Contains(in, id) {
			return "test"
		}
		return "dev"
	}
	var off []string
	scored := map[string]bool{}
	for _, l := range labels {
		if l.Lane == "ignored" {
			continue
		}
		scored[l.CVEID] = true
		if want, got := where(rule, l.CVEID), where(list, l.CVEID); want != got {
			off = append(off, fmt.Sprintf("%s: rule says %s, list says %s", l.CVEID, want, got))
		}
	}
	for _, id := range list {
		if !scored[id] {
			off = append(off, fmt.Sprintf("%s: rule says not a scored row, list says test", id))
		}
	}
	return off
}

// TestSplitFollowsItsRule stops a relabelling from leaving the test list
// off its rule unnoticed (on 12 December 2026 one left 17 rows off).
func TestSplitFollowsItsRule(t *testing.T) {
	kev := map[string]bool{}
	for id, r := range seedRecords(t) {
		kev[id] = r.Signals.KEV
	}
	files := map[string]labelFile{}
	for _, path := range []string{"../../eval/labels.json", "../../eval/labels.fable.json"} {
		lf, err := readLabels(path)
		if err != nil {
			t.Fatal(err)
		}
		files[path] = lf
	}
	lf := files["../../eval/labels.json"]
	if off := offSplit(lf.Labels, lf.Split.Test, kev); len(off) > 0 {
		want, _ := json.Marshal(testSplit(lf.Labels, kev))
		t.Errorf("eval/labels.json split.test is off its rule on %d rows:\n%s\nthe rule gives \"test\" (`go run ./cmd/eval split` prints it): %s", len(off), strings.Join(off, "\n"), want)
	}
	// labels.fable.json copies the list so runs on either file use the same rows.
	if fable := files["../../eval/labels.fable.json"].Split.Test; !slices.Equal(fable, lf.Split.Test) {
		t.Errorf("eval/labels.fable.json split.test differs from eval/labels.json:\n%v\n%v", fable, lf.Split.Test)
	}

	// The check itself: moving one row out of test must be reported.
	rule := testSplit(lf.Labels, kev)
	id, moved := rule[0], rule[1:]
	if off := offSplit(lf.Labels, moved, kev); len(off) != 1 || !strings.HasPrefix(off[0], id+": rule says test, list says dev") {
		t.Errorf("moving %s out of test: off = %q, want that one row", id, off)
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
			_, _ = fmt.Fprint(w, `{"answers":{"priority":{"probabilities":{"0":0.1,"1":0.2,"2":0.6,"3":0.1}}}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"answers":{"priority":{"choice":"P3"}}}`)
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

// `eval split` prints the list split.test must hold.
func TestSplitCommandPrintsTheRuleList(t *testing.T) {
	lf, err := readLabels("../../eval/labels.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"split", "-labels", "../../eval/labels.json", "-samples", testSamples}, &out); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !slices.Equal(got, lf.Split.Test) {
		t.Errorf("eval split printed %s (%v), want split.test %v", out.String(), err, lf.Split.Test)
	}
}
