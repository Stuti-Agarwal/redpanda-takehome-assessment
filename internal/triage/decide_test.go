// Bounds table: KEV + in inventory gives P1; not in inventory gives P4; precondition not met caps at P3.
// FallbackPriority table: severity and exploitation probability inside the same bounds.
// Score weights and the Branch table at 0.49, 0.50, 0.79 and 0.80.

package triage

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"cvetriage/internal/cve"
)

func TestBounds(t *testing.T) {
	for name, c := range map[string]struct {
		f               Facts
		highest, lowest cve.Priority
	}{
		"not in inventory":                       {Facts{KEV: true, Affected: cve.Yes}, cve.P4, cve.P4},
		"we run a fixed version":                 {Facts{InInventory: true, KEV: true, Affected: cve.No}, cve.P4, cve.P4},
		"exploited and we run it":                {Facts{InInventory: true, KEV: true, Affected: cve.Yes}, cve.P1, cve.P1},
		"exploited, affected unknown":            {Facts{InInventory: true, KEV: true, Affected: cve.Unknown}, cve.P1, cve.P1},
		"exploited beats a missing precondition": {Facts{InInventory: true, KEV: true, Affected: cve.Yes, Precondition: cve.No}, cve.P1, cve.P1},
		"precondition not met":                   {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No}, cve.P3, cve.P4},
		"precondition unknown":                   {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.Unknown}, cve.P1, cve.P4},
		"affected, not exploited":                {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.Yes}, cve.P1, cve.P4},
	} {
		if hi, lo := Bounds(c.f); hi != c.highest || lo != c.lowest {
			t.Errorf("%s: Bounds = %s..%s, want %s..%s", name, hi, lo, c.highest, c.lowest)
		}
	}
}

func TestFallbackPriority(t *testing.T) {
	ours := Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.Yes}
	with := func(f Facts, cvss, epss float64) Facts { f.CVSS, f.EPSS = cvss, epss; return f }
	for name, c := range map[string]struct {
		f    Facts
		want cve.Priority
	}{
		"critical score":               {with(ours, 9.0, 0), cve.P2},
		"likely to be exploited":       {with(ours, 0, 0.5), cve.P2},
		"high score":                   {with(ours, 7.0, 0), cve.P3},
		"some exploitation chance":     {with(ours, 0, 0.1), cve.P3},
		"just under both":              {with(ours, 6.9, 0.09), cve.P4},
		"exploited: the rule decides":  {with(Facts{InInventory: true, KEV: true}, 0, 0), cve.P1},
		"critical but not ours":        {with(Facts{}, 10, 1), cve.P4},
		"critical, precondition unmet": {with(Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No}, 10, 1), cve.P3},
	} {
		if got := FallbackPriority(c.f); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestScore(t *testing.T) {
	w := Weights{Quotes: 0.4, Model: 0.2, Agreement: 0.2, Source: 0.2}
	for _, c := range []struct {
		in   Inputs
		want float64
	}{
		{Inputs{1, 1, 1, 1}, 1},
		{Inputs{}, 0},
		{Inputs{Coverage: 1}, 0.4},
		{Inputs{Model: 1}, 0.2},
		{Inputs{Coverage: 0.5, Model: 0.9, Agreement: 1, Source: 0.3}, 0.64},
	} {
		if got := Score(c.in, w); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("Score(%+v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestBranch(t *testing.T) {
	th := Thresholds{Publish: 0.8, Review: 0.5}
	for score, want := range map[float64]Action{
		0: Review, 0.49: Review, 0.50: Verify, 0.79: Verify, 0.80: Publish, 1: Publish,
	} {
		if got := Branch(score, th); got != want {
			t.Errorf("Branch(%v) = %s, want %s", score, got, want)
		}
	}
}

func TestAgree(t *testing.T) {
	a := cve.Extraction{Product: "Acme Server", FixedVersions: []string{"5.3.50", "6.0.1"},
		AffectedRanges: []cve.Range{{From: "5.0.0", ToExcl: "5.3.50"}, {From: "6.0.0", ToExcl: "6.0.1"}}}
	same := cve.Extraction{Product: " acme  server", FixedVersions: []string{"6.0.1", "5.3.50", "5.3.50"},
		AffectedRanges: []cve.Range{a.AffectedRanges[1], a.AffectedRanges[0]}, Mitigation: "differs, and is not compared"}
	if !Agree(a, same) {
		t.Error("order, case, spacing and duplicates must not count as disagreement")
	}
	for name, change := range map[string]func(*cve.Extraction){
		"product":       func(e *cve.Extraction) { e.Product = "Acme Client" },
		"fixed version": func(e *cve.Extraction) { e.FixedVersions = []string{"5.3.50"} },
		"range bound": func(e *cve.Extraction) {
			e.AffectedRanges = []cve.Range{{From: "5.0.0", ToIncl: "5.3.50"}, a.AffectedRanges[1]}
		},
	} {
		b := a
		change(&b)
		if Agree(a, b) {
			t.Errorf("a different %s was reported as agreement", name)
		}
	}
}

func TestDecideHookReplacesTheModelCall(t *testing.T) {
	// The hook's priority is used and clamped; the model is not asked to decide.
	for name, c := range map[string]struct {
		hook cve.Priority
		err  error
		kev  bool
		want cve.Priority
		by   string
	}{
		"hook decides":              {cve.P3, nil, false, cve.P3, "classifier"},
		"hook is clamped by bounds": {cve.P4, nil, true, cve.P1, "classifier"},
		"hook fails: rules":         {"", errors.New("down"), false, cve.P2, "rules"},
		"hook returns nonsense":     {"P9", nil, false, cve.P2, "rules"},
	} {
		llm := goodLLM(0.9, "P1")
		s := setup{llm: llm, kev: fakeKEV{listed: c.kev}}
		p := s.pipeline(t)
		p.o.Decide = func(context.Context, string, Facts) (cve.Priority, error) { return c.hook, c.err }
		res, _, err := p.Run(context.Background(), acme)
		if err != nil || res.Decision.Priority != c.want || res.Decision.DecidedBy != c.by || llm.calls["decide"] != 0 {
			t.Errorf("%s: %+v, err %v, decide calls %d", name, res.Decision, err, llm.calls["decide"])
		}
		if c.by == "classifier" && !strings.Contains(res.Decision.Rationale, "billing-api") {
			t.Errorf("%s: rationale %q does not name the asset", name, res.Decision.Rationale)
		}
	}
}

func TestRedecideMatchesTheFirstDecision(t *testing.T) {
	// Running only the decide step on a stored result gives the same priority
	// as the full run, for a free and for a rule-pinned decision.
	for _, kev := range []bool{false, true} {
		s := setup{llm: goodLLM(0.9, "P3"), kev: fakeKEV{listed: kev}}
		p := s.pipeline(t)
		res, _, err := p.Run(context.Background(), acme)
		if err != nil {
			t.Fatal(err)
		}
		if d := p.Redecide(context.Background(), acme, res); d.Priority != res.Decision.Priority || d.Confidence != res.Decision.Confidence {
			t.Errorf("kev %v: redecide %+v, first %+v", kev, d, res.Decision)
		}
	}
}
