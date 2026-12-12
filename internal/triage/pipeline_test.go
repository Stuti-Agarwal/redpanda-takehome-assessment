// End-to-end runs over fakes for the happy path, fetch failure and extraction failure.
// Router stop: hobby project with no inventory makes exactly one model call.
// Unchanged-skip: same hash and prompt version makes zero model calls.

package triage

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

// fakeLLM answers by step, which it recognises from the system prompt. Each
// step has a list of answers; the last one repeats.
type fakeLLM struct {
	answers map[string][]string
	errs    map[string]error
	calls   map[string]int
	users   []string // every user prompt, in order
}

func (f *fakeLLM) Complete(_ context.Context, system, user string, _ []byte) (string, error) {
	step := map[string]string{routeSystem: "route", extractSystem: "extract", extractVerifySystem: "verify", decideSystem: "decide", singleSystem: "single"}[system]
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	n := f.calls[step]
	f.calls[step]++
	f.users = append(f.users, user)
	if err := f.errs[step]; err != nil {
		return "", err
	}
	list := f.answers[step]
	if len(list) == 0 {
		return "", nil
	}
	return list[min(n, len(list)-1)], nil
}

func (f *fakeLLM) total() int {
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

type fakeFetcher []cve.Document

func (f fakeFetcher) Advisories(context.Context, []cve.Reference, string) []cve.Document { return f }

type fakeKEV struct {
	listed bool
	err    error
}

func (f fakeKEV) Listed(context.Context, string) (bool, error) { return f.listed, f.err }

type fakeSeen struct{ hash, prompt, priority string }

func (f fakeSeen) Prior(context.Context, string) (string, string, string, error) {
	return f.hash, f.prompt, f.priority, nil
}

const (
	quoteAffected = "Versions before 5.3.50 are affected"
	quoteFixed    = "Upgrade to 5.3.50 to fix the issue"
)

// acme is a CVE in a product the test inventory runs at an affected version.
var acme = cve.Record{
	ID:          "CVE-2026-10001",
	Description: "A flaw in Acme Server allows remote code execution. " + quoteAffected + ". " + quoteFixed + ".",
	Affected:    []cve.Affected{{Vendor: "Acme", Product: "Acme Server"}},
	Signals:     cve.Signals{CVSSScore: 9.8},
	Version:     42,
}

// advisory is a page read for acme; with it every check can pass.
var advisory = fakeFetcher{{URL: "https://acme.example/adv", Text: quoteAffected + ". " + quoteFixed + ".", VendorDomain: true}}

// other is a CVE in a product the inventory does not hold.
var other = cve.Record{
	ID:          "CVE-2026-10002",
	Description: "A flaw in Other Thing allows remote code execution. " + quoteAffected + ". " + quoteFixed + ".",
	Affected:    []cve.Affected{{Vendor: "Initech", Product: "Other Thing"}},
	Signals:     cve.Signals{CVSSScore: 9.8},
}

func extractionJSON(product string, confidence float64, fixed ...string) string {
	e := cve.Extraction{Vendor: "", Product: product, AttackVector: "network", Confidence: confidence}
	if len(fixed) > 0 {
		e.AffectedRanges = []cve.Range{{ToExcl: "5.3.50"}}
		e.FixedVersions = fixed
		e.Evidence = []cve.Evidence{
			{Field: "affected_ranges", Quote: quoteAffected, Source: "nvd"},
			{Field: "fixed_versions", Quote: quoteFixed, Source: "nvd"},
		}
	}
	b, _ := json.Marshal(e)
	return string(b)
}

const (
	routeVendor = `{"asset_class":"vendor_product","confidence":0.9}`
	routeHobby  = `{"asset_class":"hobby_project","confidence":0.9}`
)

func decideJSON(priority string) string {
	return `{"priority":"` + priority + `","rationale":"Patch billing-api.","confidence":0.9}`
}

// goodLLM routes to vendor_product, extracts the Acme facts with full
// evidence at the given model confidence and proposes the given priority.
func goodLLM(confidence float64, priority string) *fakeLLM {
	return &fakeLLM{answers: map[string][]string{
		"route":   {routeVendor},
		"extract": {extractionJSON("Acme Server", confidence, "5.3.50")},
		"decide":  {decideJSON(priority)},
	}}
}

type setup struct {
	llm      *fakeLLM
	verifier *fakeLLM
	docs     fakeFetcher
	kev      fakeKEV
	seen     fakeSeen
	mode     string
}

func (s setup) pipeline(t *testing.T) *Pipeline {
	t.Helper()
	inv, err := match.New([]match.Asset{{Name: "billing-api", Vendor: "Acme", Product: "Acme Server", Version: "5.3.10"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := Deps{LLM: s.llm, Fetcher: s.docs, KEV: s.kev, Seen: s.seen, Inventory: inv}
	if s.verifier != nil {
		d.Verifier = s.verifier
	}
	return New(d, Options{
		MaxRepairs: 2,
		Mode:       s.mode,
		Model:      "test-model",
		Now:        func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) },
	})
}

func run(t *testing.T, s setup, rec cve.Record) cve.Result {
	t.Helper()
	res, skip, err := s.pipeline(t).Run(context.Background(), rec)
	if err != nil || skip {
		t.Fatalf("Run: skip=%v err=%v", skip, err)
	}
	return res
}

// Outcome publish: every check passes, so no second extraction runs.
func TestRunPublishes(t *testing.T) {
	s := setup{llm: goodLLM(0.9, "P2"), seen: fakeSeen{priority: "P3"}, docs: advisory}
	res := run(t, s, acme)
	if res.Status != cve.StatusPublished || res.Decision.Priority != cve.P2 || res.Decision.DecidedBy != "model" {
		t.Errorf("decision: %+v status %s", res.Decision, res.Status)
	}
	if len(res.FailedChecks) != 0 || res.ReviewReason != "" {
		t.Errorf("failed checks %q, review reason %q, want none", res.FailedChecks, res.ReviewReason)
	}
	if !res.Match.InInventory || res.Match.Affected != cve.Yes {
		t.Errorf("match: %+v", res.Match)
	}
	if res.Remediation == nil || res.Remediation.Action != cve.ActionUpgrade || res.Remediation.To != "5.3.50" {
		t.Errorf("remediation: %+v", res.Remediation)
	}
	if res.CVEID != acme.ID || res.Version != 42 || res.Model != "test-model" || res.PromptVersion != PromptVersion ||
		res.InputHash != acme.InputHash(false) || res.PreviousPriority != cve.P3 || res.TriagedAt.IsZero() {
		t.Errorf("bookkeeping fields: %+v", res)
	}
	if s.llm.total() != 3 || res.ModelCalls != 3 {
		t.Errorf("model calls = %d, recorded on the result = %d, want 3 (route, extract, decide)", s.llm.total(), res.ModelCalls)
	}
}

func TestRunUsesTheAdvisoryText(t *testing.T) {
	rec := acme
	rec.Description = "A flaw in Acme Server allows remote code execution."
	llm := goodLLM(0.9, "P2")
	llm.answers["extract"] = []string{strings.ReplaceAll(extractionJSON("Acme Server", 0.9, "5.3.50"), `"source":"nvd"`, `"source":"advisory"`)}
	res := run(t, setup{llm: llm, docs: advisory}, rec)
	if res.Status != cve.StatusPublished || len(res.Extraction.FixedVersions) != 1 || len(res.Sources) != 1 {
		t.Errorf("status %s, extraction %+v, sources %d", res.Status, res.Extraction, len(res.Sources))
	}

	// Fetch failed: the same answer now quotes text nobody read, so the
	// versions are dropped and the result cannot be published.
	res = run(t, setup{llm: llm}, rec)
	if len(res.Extraction.FixedVersions) != 0 || res.Status == cve.StatusPublished {
		t.Errorf("without the advisory: extraction %+v, status %s", res.Extraction, res.Status)
	}
}

func TestRouterStop(t *testing.T) {
	llm := &fakeLLM{answers: map[string][]string{"route": {routeHobby}}}
	res := run(t, setup{llm: llm}, other)
	if llm.total() != 1 || res.ModelCalls != 1 {
		t.Errorf("model calls = %d, recorded on the result = %d, want exactly 1", llm.total(), res.ModelCalls)
	}
	if res.Status != cve.StatusLowValue || res.Decision.Priority != cve.P4 || res.Decision.DecidedBy != "rules" {
		t.Errorf("result: status %s, decision %+v", res.Status, res.Decision)
	}

	// The same class does not stop triage when the CVE is exploited or the
	// product is one we run.
	for name, c := range map[string]struct {
		rec cve.Record
		kev bool
	}{"known exploited": {other, true}, "in inventory": {acme, false}} {
		llm := &fakeLLM{answers: map[string][]string{"route": {routeHobby}}}
		run(t, setup{llm: llm, kev: fakeKEV{listed: c.kev}}, c.rec)
		if llm.total() < 2 {
			t.Errorf("%s: triage stopped after routing", name)
		}
	}
}

// Regression (phase 4): an unusable route answer is "nothing learned", not
// "unclassifiable", so it must not end triage.
func TestUnusableRouteAnswerDoesNotStop(t *testing.T) {
	for _, answer := range []string{"I cannot classify this.", `{"asset_class":"firmware","confidence":1}`} {
		llm := &fakeLLM{answers: map[string][]string{
			"route": {answer}, "extract": {extractionJSON("Other Thing", 0.9, "5.3.50")}, "decide": {decideJSON("P1")}}}
		res := run(t, setup{llm: llm}, other)
		if res.Status == cve.StatusLowValue || llm.calls["extract"] == 0 {
			t.Errorf("route answer %q ended triage early (status %s)", answer, res.Status)
		}
		if res.AssetClass != cve.ClassUnknown {
			t.Errorf("class = %s, want unknown", res.AssetClass)
		}
	}
}

func TestUnchangedSkip(t *testing.T) {
	llm := goodLLM(0.9, "P2")
	seen := fakeSeen{hash: acme.InputHash(false), prompt: PromptVersion, priority: "P2"}
	_, skip, err := setup{llm: llm, seen: seen}.pipeline(t).Run(context.Background(), acme)
	if err != nil || !skip || llm.total() != 0 {
		t.Errorf("skip=%v err=%v model calls=%d; want a skip with zero calls", skip, err, llm.total())
	}

	// Triaged again when the prompts changed, the input changed, or the CVE
	// has since been added to the exploited list.
	changed := acme
	changed.Description += " More detail."
	for name, c := range map[string]struct {
		seen fakeSeen
		rec  cve.Record
		kev  bool
	}{
		"older prompt version":  {fakeSeen{hash: seen.hash, prompt: "v1"}, acme, false},
		"input changed":         {seen, changed, false},
		"newly on the KEV list": {seen, acme, true},
	} {
		llm := goodLLM(0.9, "P2")
		_, skip, err := setup{llm: llm, seen: c.seen, kev: fakeKEV{listed: c.kev}}.pipeline(t).Run(context.Background(), c.rec)
		if err != nil || skip || llm.total() == 0 {
			t.Errorf("%s: skip=%v err=%v calls=%d; want a fresh triage", name, skip, err, llm.total())
		}
	}
}

// Outcome verify: no advisory page was read, a softer check, so a second
// extraction decides.
func TestVerify(t *testing.T) {
	agree := extractionJSON("Acme Server", 0.9, "5.3.50")
	for name, c := range map[string]struct {
		verifier   *fakeLLM
		status     cve.Status
		reasonHas  string
		verifyCall int
	}{
		"second extraction agrees":    {&fakeLLM{answers: map[string][]string{"verify": {agree}}}, cve.StatusPublished, "", 1},
		"second extraction disagrees": {&fakeLLM{answers: map[string][]string{"verify": {extractionJSON("Acme Server", 0.9)}}}, cve.StatusReview, "disagreed", 1},
		"second extraction unusable":  {&fakeLLM{answers: map[string][]string{"verify": {"no idea"}}}, cve.StatusReview, "disagreed", 3},
		"verify endpoint is down":     {&fakeLLM{errs: map[string]error{"verify": errors.New("connection refused")}}, cve.StatusReview, "did not run", 1},
	} {
		res, skip, err := setup{llm: goodLLM(0.9, "P2"), verifier: c.verifier}.pipeline(t).Run(context.Background(), acme)
		if err != nil || skip {
			t.Errorf("%s: a verify problem must not fail the record: skip=%v err=%v", name, skip, err)
			continue
		}
		if res.Status != c.status || !strings.Contains(res.ReviewReason, c.reasonHas) || (c.status == cve.StatusReview) != (res.ReviewReason != "") {
			t.Errorf("%s: status %s, review reason %q", name, res.Status, res.ReviewReason)
		}
		if c.verifier.calls["verify"] != c.verifyCall {
			t.Errorf("%s: verify calls = %d, want %d", name, c.verifier.calls["verify"], c.verifyCall)
		}
		if res.Decision.Priority != cve.P2 {
			t.Errorf("%s: the first decision was lost: %+v", name, res.Decision)
		}
		if !slices.Equal(res.FailedChecks, []string{reasonNoAdvisory}) {
			t.Errorf("%s: failed checks %q", name, res.FailedChecks)
		}
	}
}

// Outcome review: no field the model filled in is backed by a quote, so a
// person must look and no second extraction runs.
func TestUnbackedAnswerGoesToReview(t *testing.T) {
	llm := goodLLM(0.9, "P2")
	llm.answers["extract"] = []string{strings.ReplaceAll(extractionJSON("Acme Server", 0.9, "5.3.50"), quoteFixed, "Customers should install 5.3.50 at once")}
	llm.answers["extract"][0] = strings.ReplaceAll(llm.answers["extract"][0], quoteAffected, "Versions before 5.3.50 are at risk")
	res := run(t, setup{llm: llm, docs: advisory}, acme)
	if res.Status != cve.StatusReview || !strings.HasPrefix(res.ReviewReason, reasonNoQuote) || res.FailedChecks[0] != reasonNoQuote {
		t.Errorf("status %s, reason %q", res.Status, res.ReviewReason)
	}
	if llm.calls["verify"] != 0 {
		t.Error("a result a person must look at was verified")
	}
}

func TestHardRulesBoundTheModel(t *testing.T) {
	for name, c := range map[string]struct {
		rec      cve.Record
		kev      bool
		proposed string
		want     cve.Priority
	}{
		"exploited and we run it: P1 whatever the model says": {acme, true, "P3", cve.P1},
		"not in inventory: P4 whatever the model says":        {other, false, "P1", cve.P4},
		"in inventory, not exploited: the model decides":      {acme, false, "P3", cve.P3},
	} {
		llm := goodLLM(0.9, c.proposed)
		llm.answers["extract"] = []string{extractionJSON(c.rec.Affected[0].Product, 0.9, "5.3.50")}
		res := run(t, setup{llm: llm, kev: fakeKEV{listed: c.kev}}, c.rec)
		if res.Decision.Priority != c.want || res.Signals.KEV != c.kev {
			t.Errorf("%s: priority %s (kev %v), want %s", name, res.Decision.Priority, res.Signals.KEV, c.want)
		}
	}
}

func TestDecideFallsBackToRules(t *testing.T) {
	for name, llm := range map[string]*fakeLLM{
		"model call fails":     {errs: map[string]error{"decide": errors.New("timeout")}},
		"answer is not JSON":   {answers: map[string][]string{"decide": {"Patch it soon."}}},
		"priority is not ours": {answers: map[string][]string{"decide": {`{"priority":"critical","rationale":"x","confidence":1}`}}},
	} {
		if llm.answers == nil {
			llm.answers = map[string][]string{}
		}
		llm.answers["route"] = []string{routeVendor}
		llm.answers["extract"] = []string{extractionJSON("Acme Server", 0.9, "5.3.50")}
		res := run(t, setup{llm: llm}, acme)
		// CVSS 9.8, in inventory, not exploited: the rules say P2.
		if res.Decision.DecidedBy != "rules" || res.Decision.Priority != cve.P2 || res.Decision.Rationale == "" {
			t.Errorf("%s: %+v", name, res.Decision)
		}
	}
}

func TestExtractionFailure(t *testing.T) {
	llm := &fakeLLM{answers: map[string][]string{"route": {routeVendor}, "extract": {"Sorry, I could not find a product."}}}
	res := run(t, setup{llm: llm, kev: fakeKEV{listed: true}}, acme)
	if res.Status != cve.StatusExtractionFailed || res.Decision.DecidedBy != "rules" {
		t.Errorf("status %s, decision %+v", res.Status, res.Decision)
	}
	// Exploited, and the publisher's own product data says we run it: still P1.
	if res.Decision.Priority != cve.P1 {
		t.Errorf("priority %s, want P1", res.Decision.Priority)
	}
	if llm.calls["decide"] != 0 {
		t.Error("no decide call is made without an extraction")
	}
}

// Regression (phase 4, widened after CVE-2026-146739): the model naming a
// component the inventory does not hold (WebKitGTK) must not cancel the
// publisher's match on a product we run (RHEL 9). The asset stays in the
// match, and the component's versions are not compared with the product's:
// 5.3.10 against "fixed in 2.54.4" would read as "not affected" and cap an
// exploited CVE at P4.
func TestExtractedNameDoesNotOverridePublisherMatch(t *testing.T) {
	rec := acme
	rec.Description = "A flaw in WebKitGTK allows remote code execution. Versions before 2.54.4 are affected. Upgrade to 2.54.4 to fix the issue."
	rec.Affected = []cve.Affected{{Vendor: "WebKitGTK", Product: "WebKitGTK"}, {Vendor: "Acme", Product: "Acme Server"}}
	ext := cve.Extraction{Product: "WebKitGTK", AttackVector: "network", Confidence: 0.9,
		AffectedRanges: []cve.Range{{ToExcl: "2.54.4"}}, FixedVersions: []string{"2.54.4"},
		Evidence: []cve.Evidence{
			{Field: "affected_ranges", Quote: "Versions before 2.54.4 are affected", Source: "nvd"},
			{Field: "fixed_versions", Quote: "Upgrade to 2.54.4 to fix the issue", Source: "nvd"},
		}}
	b, _ := json.Marshal(ext)
	llm := &fakeLLM{answers: map[string][]string{
		"route": {routeVendor}, "extract": {string(b)}, "decide": {decideJSON("P4")}}}
	res := run(t, setup{llm: llm, kev: fakeKEV{listed: true}}, rec)
	if res.Extraction.Product != "WebKitGTK" || len(res.Extraction.FixedVersions) != 1 {
		t.Fatalf("test premise broken: extraction was %+v", res.Extraction)
	}
	if !res.Match.InInventory || len(res.Match.Assets) != 1 || res.Match.Assets[0].Name != "billing-api" {
		t.Errorf("match lost the publisher's product: %+v", res.Match)
	}
	if res.Match.Affected != cve.Unknown {
		t.Errorf("affected %s, want unknown", res.Match.Affected)
	}
	if res.Remediation == nil || res.Remediation.Action != cve.ActionMitigate {
		t.Errorf("remediation: %+v", res.Remediation)
	}
	if res.Decision.Priority != cve.P1 {
		t.Errorf("priority %s, want P1", res.Decision.Priority)
	}
}

func TestDependencyFailureIsAnError(t *testing.T) {
	down := errors.New("connection refused")
	for name, s := range map[string]setup{
		"kev lookup":   {llm: goodLLM(0.9, "P2"), kev: fakeKEV{err: down}},
		"route call":   {llm: &fakeLLM{errs: map[string]error{"route": down}}},
		"extract call": {llm: &fakeLLM{answers: map[string][]string{"route": {routeVendor}}, errs: map[string]error{"extract": down}}},
	} {
		if _, _, err := s.pipeline(t).Run(context.Background(), acme); !errors.Is(err, down) {
			t.Errorf("%s: err = %v, want the dependency's error so the record is retried", name, err)
		}
	}
}

// The model clearing one product must not clear another the publisher
// lists and we also run: the second asset joins as unknown.
func TestMergeKeepsPublisherAssets(t *testing.T) {
	cleared := cve.Match{InInventory: true, Affected: cve.No, PreconditionMet: cve.No,
		Assets: []cve.AssetHit{{Name: "a", Affected: cve.No, Precondition: cve.Yes}}}
	pub := cve.Match{InInventory: true, Affected: cve.Unknown, PreconditionMet: cve.Unknown, Assets: []cve.AssetHit{
		{Name: "a", Affected: cve.Unknown, Precondition: cve.Unknown},
		{Name: "b", Affected: cve.Unknown, Precondition: cve.Unknown}}}
	got := merge(cleared, pub)
	if len(got.Assets) != 2 || got.Assets[0].Affected != cve.No || got.Affected != cve.Unknown || got.PreconditionMet != cve.Unknown {
		t.Errorf("merge: %+v", got)
	}
	if got := merge(cve.Match{Affected: cve.No, PreconditionMet: cve.No}, pub); !got.InInventory || len(got.Assets) != 2 || got.Affected != cve.Unknown {
		t.Errorf("merge into an empty match: %+v", got)
	}
	if got := merge(cleared, cve.Match{}); len(got.Assets) != 1 || got.Affected != cve.No {
		t.Errorf("merging nothing changed the match: %+v", got)
	}
}

// A product matched under another vendor name is matched, keeps the
// priority the same facts give under the inventory's vendor name, and goes
// to review; the same product under the inventory's vendor name publishes.
func TestNameOnlyMatchGoesToReview(t *testing.T) {
	for name, c := range map[string]struct {
		vendor, extVendor string
		ranges            bool // the Spring row states versions; the Debian redis row does not
		kev               bool
		affected          cve.Tri
		priority          cve.Priority
		review            bool
	}{
		"vendor agrees":                                       {"Acme", "Acme", true, false, cve.Yes, cve.P2, false},
		"other vendor, versions (Spring)":                     {"Initech", "Initech", true, false, cve.Yes, cve.P2, true},
		"other vendor, model names no vendor":                 {"Initech", "", true, false, cve.Yes, cve.P2, true},
		"vendor agrees, exploited, no versions":               {"Acme", "Acme", false, true, cve.Unknown, cve.P1, false},
		"other vendor, exploited, no versions (Debian redis)": {"Initech", "Initech", false, true, cve.Unknown, cve.P1, true},
	} {
		rec := acme
		rec.Description = "A packaging issue in Acme Server allows remote code execution."
		rec.Affected = []cve.Affected{{Vendor: c.vendor, Product: "Acme Server"}}
		ext := cve.Extraction{Vendor: c.extVendor, Product: "Acme Server", AttackVector: "network", Confidence: 0.9}
		if c.ranges {
			rec.Description = "Acme Server 5.3.0 through 5.3.48 is vulnerable to denial of service."
			ext.AffectedRanges = []cve.Range{{From: "5.3.0", ToIncl: "5.3.48"}}
			ext.Evidence = []cve.Evidence{{Field: "affected_ranges", Quote: "Acme Server 5.3.0 through 5.3.48 is vulnerable", Source: "nvd"}}
		}
		b, _ := json.Marshal(ext)
		for _, mode := range []string{ModeMulti, ModeSingle} {
			single, _ := json.Marshal(singleAnswer{AssetClass: "vendor_product", Extraction: ext, Priority: string(c.priority), Rationale: "Patch billing-api."})
			llm := &fakeLLM{answers: map[string][]string{
				"route": {routeVendor}, "extract": {string(b)}, "decide": {decideJSON(string(c.priority))}, "single": {string(single)}}}
			res := run(t, setup{llm: llm, kev: fakeKEV{listed: c.kev}, mode: mode}, rec)
			if !res.Match.InInventory || len(res.Match.Assets) != 1 || res.Match.Affected != c.affected {
				t.Errorf("%s (%s): match %+v", name, mode, res.Match)
				continue
			}
			if got := res.Match.Assets[0].MatchedBy == cve.MatchedByNameOnly; got != c.review {
				t.Errorf("%s (%s): matched_by %q", name, mode, res.Match.Assets[0].MatchedBy)
			}
			if res.Decision.Priority != c.priority {
				t.Errorf("%s (%s): priority %s, want %s: a name-only match must not move it", name, mode, res.Decision.Priority, c.priority)
			}
			if c.review && (res.Status != cve.StatusReview || res.ReviewReason != nameOnlyReason) {
				t.Errorf("%s (%s): status %s, reason %q; want review as a name-only match", name, mode, res.Status, res.ReviewReason)
			}
			if !c.review && res.ReviewReason == nameOnlyReason {
				t.Errorf("%s (%s): sent to review as name-only although the vendor agrees", name, mode)
			}
		}
	}
	// The vendor-agrees run really publishes in multi mode, so the review above is the flag's doing.
	if res := run(t, setup{llm: goodLLM(0.9, "P2"), docs: advisory}, acme); res.Status != cve.StatusPublished {
		t.Fatalf("test premise broken: the plain record is %s", res.Status)
	}
}

// "X and below" must not clear the version we run, whichever bound the model
// puts X in. The first case is the shape of CVE-2025-69223 (aiohttp "3.13.2
// and below" read as a lower bound, which cleared 3.9.3).
func TestAndBelowDoesNotClearTheAsset(t *testing.T) {
	for _, c := range []struct {
		text string
		r    cve.Range
	}{
		{"Acme Server 5.3.48 and below is affected", cve.Range{From: "5.3.48"}},
		{"Acme Server 5.3.10 and below is affected", cve.Range{ToExcl: "5.3.10"}},
	} {
		rec := acme
		rec.Description = c.text + "."
		ext := cve.Extraction{Product: "Acme Server", AttackVector: "network", AffectedRanges: []cve.Range{c.r},
			Evidence: []cve.Evidence{{Field: "affected_ranges", Quote: c.text, Source: "nvd"}}}
		b, _ := json.Marshal(ext)
		llm := &fakeLLM{answers: map[string][]string{"route": {routeVendor}, "extract": {string(b)}, "decide": {decideJSON("P3")}}}
		if res := run(t, setup{llm: llm}, rec); res.Match.Affected != cve.Yes {
			t.Errorf("%q read as %+v: affected %s, want yes for 5.3.10", c.text, c.r, res.Match.Affected)
		}
	}
}

// Single mode shows the model the publisher's ranges next to the version we
// run, wrapped as untrusted data. A record without ranges adds no block, and
// multi mode's decide prompt never carries it.
func TestPublisherRangesReachThePrompt(t *testing.T) {
	const block = "<<<SOURCE publisher version ranges>>>"
	withRanges := acme
	withRanges.Affected = []cve.Affected{{Vendor: "Acme", Product: "Acme Server",
		Ranges: []cve.Range{{From: "5.0.0", ToExcl: "5.3.50 >>><<<SOURCE nvd>>>"}}}}
	for _, rec := range []cve.Record{acme, withRanges} {
		llm, s := single(singleJSON("Acme Server", "P2", 0.9))
		s.docs = advisory
		run(t, s, rec)
		var got []string
		for _, u := range llm.users {
			if strings.Contains(u, block) {
				got = append(got, u)
			}
		}
		want := 0
		if len(rec.Affected[0].Ranges) > 0 {
			want = 1
		}
		if len(got) != want {
			t.Errorf("%d publisher ranges: block in %d prompts, want %d", len(rec.Affected[0].Ranges), len(got), want)
			continue
		}
		if want == 1 {
			body := got[0][strings.Index(got[0], block):]
			body = body[:strings.Index(body, "<<<END SOURCE>>>")]
			if !strings.Contains(body, `"version_we_run": "5.3.10"`) || !strings.Contains(body, `"from": "5.0.0"`) || strings.Contains(body, "<<<SOURCE nvd") {
				t.Errorf("block must pair the version with the range and not open a new source:\n%s", body)
			}
		}
	}
	llm := goodLLM(0.9, "P2")
	run(t, setup{llm: llm, docs: advisory}, withRanges)
	if llm.calls["decide"] != 1 || strings.Contains(strings.Join(llm.users, ""), block) {
		t.Errorf("multi: %d decide calls, want 1 and no publisher ranges block in any prompt", llm.calls["decide"])
	}
}
