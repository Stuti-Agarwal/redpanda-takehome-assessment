// Bounds table: KEV + in inventory gives P1; not in inventory gives P4; precondition not met caps at P3; P1 needs KEV or a call path; template code and dev dependencies cap at P2, test folders at P3 (TestBoundsByPath, TestClassOf).
// FallbackPriority table: severity and exploitation probability inside the same bounds.
// check: one case per named check, and a review reason beating a verify one.

package triage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/reach"
)

func TestBounds(t *testing.T) {
	for name, c := range map[string]struct {
		f               Facts
		highest, lowest cve.Priority
	}{
		"not in inventory":       {Facts{KEV: true, Affected: cve.Yes}, cve.P4, cve.P4},
		"we run a fixed version": {Facts{InInventory: true, Affected: cve.No}, cve.P4, cve.P4},
		// The versions can be read wrong; an exploited CVE we hold keeps its ceiling and goes to review.
		"exploited, versions say fixed":          {Facts{InInventory: true, KEV: true, Affected: cve.No}, cve.P1, cve.P1},
		"exploited, fixed, test folder only":     {Facts{InInventory: true, KEV: true, Affected: cve.No, Class: Test}, cve.P3, cve.P3},
		"exploited and we run it":                {Facts{InInventory: true, KEV: true, Affected: cve.Yes}, cve.P1, cve.P1},
		"exploited, affected unknown":            {Facts{InInventory: true, KEV: true, Affected: cve.Unknown}, cve.P1, cve.P1},
		"exploited beats a missing precondition": {Facts{InInventory: true, KEV: true, Affected: cve.Yes, Precondition: cve.No}, cve.P1, cve.P1},
		"precondition not met":                   {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No}, cve.P3, cve.P4},
		"precondition unknown":                   {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.Unknown}, cve.P2, cve.P4},
		"affected, not exploited: no P1":         {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.Yes}, cve.P2, cve.P4},
		"code reachable allows P1":               {Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.Yes}, cve.P1, cve.P4},
		"reachable, precondition not met":        {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No, Reachable: cve.Yes}, cve.P3, cve.P4},
		"reachability unknown: no P1":            {Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.Unknown}, cve.P2, cve.P4},
		"not reachable: no P1":                   {Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.No}, cve.P2, cve.P4},
		"not reachable, precondition not met":    {Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No, Reachable: cve.No}, cve.P3, cve.P4},
		"exploited, not reachable":               {Facts{InInventory: true, KEV: true, Affected: cve.Yes, Reachable: cve.No}, cve.P1, cve.P1},
		"not reachable but not ours":             {Facts{Reachable: cve.No}, cve.P4, cve.P4},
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
		"EPSS unknown":                 {func() Facts { f := with(ours, 6.9, 0); f.EPSSUnknown = true; return f }(), cve.P2},
		"exploited: the rule decides":  {with(Facts{InInventory: true, KEV: true}, 0, 0), cve.P1},
		"critical but not ours":        {with(Facts{}, 10, 1), cve.P4},
		"critical, precondition unmet": {with(Facts{InInventory: true, Affected: cve.Yes, Precondition: cve.No}, 10, 1), cve.P3},
	} {
		if got := FallbackPriority(c.f); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// One case per check: every check passing publishes, a contradiction or a
// fully unbacked answer reviews, something missing verifies.
func TestCheck(t *testing.T) {
	ext := cve.Extraction{Product: "Acme Server"}
	page := []cve.Document{{URL: "https://acme.example/adv"}}
	noProduct := acme
	noProduct.Affected = []cve.Affected{{Vendor: "Acme", Product: "n/a"}}
	django := acme
	django.Affected = []cve.Affected{{Vendor: "Django Software Foundation", Product: "Django"}}
	for name, c := range map[string]struct {
		rec             cve.Record
		class           cve.AssetClass
		product         string
		claimed, backed int
		docs            []cve.Document
		want            Action
		reasons         []string
	}{
		"every check passes":        {acme, cve.ClassVendorProduct, "Acme Server", 2, 2, page, Publish, nil},
		"nothing backed":            {acme, cve.ClassVendorProduct, "Acme Server", 2, 0, page, Review, []string{reasonNoQuote}},
		"another product":           {acme, cve.ClassVendorProduct, "Other Thing", 2, 2, page, Review, []string{reasonOtherProduct}},
		"hobby project we run":      {acme, cve.ClassHobbyProject, "Acme Server", 2, 2, page, Review, []string{reasonHobby}},
		"some fields cleared":       {acme, cve.ClassVendorProduct, "Acme Server", 2, 1, page, Verify, []string{reasonSomeQuotes}},
		"nothing stated":            {acme, cve.ClassVendorProduct, "Acme Server", 0, 0, page, Verify, []string{reasonNothingStated}},
		"publisher names nothing":   {noProduct, cve.ClassVendorProduct, "Acme Server", 2, 2, page, Verify, []string{reasonNoPublisher}},
		"router could not classify": {acme, cve.ClassUnknown, "Acme Server", 2, 2, page, Verify, []string{reasonUnclassified}},
		"no advisory page":          {acme, cve.ClassVendorProduct, "Acme Server", 2, 2, nil, Verify, []string{reasonNoAdvisory}},
		// A review reason wins, and the verify reasons are kept beside it.
		"review and verify": {acme, cve.ClassUnknown, "Acme Server", 2, 0, nil, Review, []string{reasonNoQuote, reasonUnclassified, reasonNoAdvisory}},
		// Either name containing the other on whole words is the same
		// product; "go" is not part of "django".
		"shorter product name":       {acme, cve.ClassVendorProduct, "acme server 5", 2, 2, page, Publish, nil},
		"a word inside another word": {django, cve.ClassVendorProduct, "go", 2, 2, page, Review, []string{reasonOtherProduct}},
	} {
		ext.Product = c.product
		got, reasons := check(c.rec, c.class, ext, c.claimed, c.backed, nil, c.docs)
		if got != c.want || !slices.Equal(reasons, c.reasons) {
			t.Errorf("%s: %s %q, want %s %q", name, got, reasons, c.want, c.reasons)
		}
	}
	// A value dropped on its own is a verify reason, named by field and index.
	ext.Product = "Acme Server"
	if got, reasons := check(acme, cve.ClassVendorProduct, ext, 2, 2, []string{"affected_ranges[1]"}, page); got != Verify ||
		!slices.Equal(reasons, []string{reasonDropped + "affected_ranges[1]"}) {
		t.Errorf("a dropped value: %s %q", got, reasons)
	}
}

// One case per match check: each sends the result to review, its reason
// first and the extraction's reasons kept beside it; none passing changes
// nothing.
func TestWithMatchChecks(t *testing.T) {
	ran := Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.Yes}
	notRan := Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.No}
	exact := cve.Match{Assets: []cve.AssetHit{{Name: "billing", Repo: "billing", Affected: cve.Yes}}}
	noCallPath := cve.Match{Assets: []cve.AssetHit{{Name: "billing", Repo: "billing", Affected: cve.Yes, Reachable: cve.No}}}
	nameOnlyPkg := cve.Match{Assets: []cve.AssetHit{{Name: "pkg", Affected: cve.Yes, NameOnly: true}}}
	unclearPkg := exact
	unclearPkg.NameChecks = []cve.NameCheck{{Product: "Next.js", Ecosystem: "npm", Package: "nextjs", Verdict: "unclear"}}
	openEnded := cve.Match{Assets: []cve.AssetHit{{Name: "billing", Version: "5.3.10", Repo: "billing", Affected: cve.Yes, OpenEnded: "no GitHub repository is known for the package"}}}
	confirmed := cve.Match{Assets: []cve.AssetHit{{Name: "billing", Version: "5.3.10", Repo: "billing", Affected: cve.Yes, OpenEnded: "no GitHub repository is known for the package", ConfirmedBy: "govulncheck"}}}
	otherVendor := cve.Match{Assets: []cve.AssetHit{{Name: "billing", Repo: "billing", Affected: cve.Yes, MatchedBy: cve.MatchedByNameOnly}}}
	unreached := "a scan of billing found no call path to the vulnerable code"
	for name, c := range map[string]struct {
		action Action
		failed []string
		f      Facts
		m      cve.Match
		want   Action
		first  string // the first reason; "" means the input comes back unchanged
	}{
		"every check passes":                {Publish, nil, ran, exact, Publish, ""},
		"verify is kept":                    {Verify, []string{reasonNoAdvisory}, ran, exact, Verify, ""},
		"not reached":                       {Publish, nil, notRan, noCallPath, Review, unreached},
		"not reached, exploited":            {Publish, nil, Facts{InInventory: true, Affected: cve.Yes, Reachable: cve.No, KEV: true}, exact, Publish, ""},
		"name-only package":                 {Publish, nil, ran, nameOnlyPkg, Review, reasonNameOnlyPackage},
		"unclear close name":                {Publish, nil, ran, unclearPkg, Review, reasonUnclearName + "nextjs (npm) for Next.js"},
		"open-ended range":                  {Publish, nil, ran, openEnded, Review, reasonOpenEnded + "billing 5.3.10 (no GitHub repository is known for the package)"},
		"open-ended, scanner named the fix": {Publish, nil, ran, confirmed, Publish, ""},
		"verify becomes review":             {Verify, []string{reasonNoAdvisory}, notRan, noCallPath, Review, unreached},
		"after an existing review":          {Review, []string{reasonNoQuote}, ran, nameOnlyPkg, Review, reasonNameOnlyPackage},
		"other vendor's name, after verify": {Verify, []string{reasonNoAdvisory}, ran, otherVendor, Review, nameOnlyReason},
		"unsettled bound":                   {Publish, nil, Facts{InInventory: true, Affected: cve.Unknown, Unsettled: []string{"affected_ranges[0]"}}, exact, Review, reasonUnsettledBound + "affected_ranges[0]"},
		"unsettled bound, not ours":         {Publish, nil, Facts{Unsettled: []string{"affected_ranges[0]"}}, cve.Match{}, Publish, ""},
	} {
		got, reasons := withMatchChecks(c.action, c.failed, c.f, c.m)
		if got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if c.first == "" {
			if !slices.Equal(reasons, c.failed) {
				t.Errorf("%s: reasons %q, want %q unchanged", name, reasons, c.failed)
			}
			continue
		}
		if len(reasons) != 1+len(c.failed) || !strings.HasPrefix(reasons[0], c.first) || !slices.Equal(reasons[1:], c.failed) {
			t.Errorf("%s: reasons %q, want %q first, then %q", name, reasons, c.first, c.failed)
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
	// as the full run, for a free and for a rule-pinned decision, and for a P1
	// that only a call path allows.
	for name, s := range map[string]setup{
		"free":        {llm: goodLLM(0.9, "P3")},
		"KEV":         {llm: goodLLM(0.9, "P3"), kev: fakeKEV{listed: true}},
		"a call path": {llm: goodLLM(0.9, "P1"), reach: finding(acme.ID, "billing", cve.Yes), assets: []match.Asset{scanned}},
	} {
		p := s.pipeline(t)
		res, _, err := p.Run(context.Background(), acme)
		if err != nil {
			t.Fatal(err)
		}
		if d := p.Redecide(context.Background(), acme, res); d != res.Decision {
			t.Errorf("%s: redecide %+v, first %+v", name, d, res.Decision)
		}
	}
}

// The owner's rule: a P1 needs a rule signal, KEV or a call path to the
// flaw. Rules say P2 (CVSS 9.8) and the model says P1 in both modes;
// without a signal the result is P2.
func TestP1NeedsARuleSignal(t *testing.T) {
	for name, c := range map[string]struct {
		kev   bool
		reach *reach.Index
		want  cve.Priority
		by    string // a cut P1 is decided by rules, its rationale not shown
	}{
		"no KEV, nothing reachable": {false, nil, cve.P2, "rules"},
		"KEV":                       {true, nil, cve.P1, "model"},
		"a call path":               {false, finding(acme.ID, "billing", cve.Yes), cve.P1, "model"},
	} {
		for _, mode := range []string{ModeMulti, ModeSingle} {
			llm := goodLLM(0.9, "P1")
			llm.answers["single"] = []string{singleJSON("Acme Server", "P1", 0.9)}
			res := run(t, setup{llm: llm, mode: mode, docs: advisory, kev: fakeKEV{listed: c.kev}, reach: c.reach, assets: []match.Asset{scanned}}, acme)
			if res.Decision.Priority != c.want {
				t.Errorf("%s, %s mode: priority %s, want %s", name, mode, res.Decision.Priority, c.want)
			}
			if d := res.Decision; d.DecidedBy != c.by || (c.by == "rules") != strings.HasPrefix(d.Rationale, "Decided by rules: the model proposed P1") {
				t.Errorf("%s, %s mode: decided by %s, rationale %q", name, mode, d.DecidedBy, d.Rationale)
			}
		}
	}
}

// Where the pinned package sits decides how urgent it can be: code the
// product runs, then template code users copy and dev dependencies, then
// test folders; test fixtures are not in the inventory at all (see
// scan.TestScanSkipsWhatGoDoesNotBuild).
func TestBoundsByPath(t *testing.T) {
	hit := func(source string, dev bool) cve.AssetHit {
		return cve.AssetHit{Source: source, Dev: dev, Affected: cve.Yes}
	}
	for name, c := range map[string]struct {
		assets          []cve.AssetHit
		held, kev       bool
		reach           cve.Tri
		highest, lowest cve.Priority
	}{
		"product, exploited":           {[]cve.AssetHit{hit("go.mod", false)}, true, true, "", cve.P1, cve.P1},
		"product, reachable":           {[]cve.AssetHit{hit("go.mod", false)}, true, false, cve.Yes, cve.P1, cve.P4},
		"template, exploited":          {[]cve.AssetHit{hit("internal/agent/template/uv.lock", false)}, true, true, "", cve.P2, cve.P2},
		"template, reachable":          {[]cve.AssetHit{hit("examples/basic/go.mod", false)}, true, false, cve.Yes, cve.P2, cve.P4},
		"dev, exploited":               {[]cve.AssetHit{hit("frontend/package-lock.json", true)}, true, true, "", cve.P2, cve.P2},
		"dev, reachable":               {[]cve.AssetHit{hit("frontend/package-lock.json", true)}, true, false, cve.Yes, cve.P2, cve.P4},
		"test folder, exploited":       {[]cve.AssetHit{hit("tests/e2e/package-lock.json", false)}, true, true, "", cve.P3, cve.P3},
		"test folder, no signal":       {[]cve.AssetHit{hit("spec/requirements.txt", false)}, true, false, "", cve.P3, cve.P4},
		"mixed: product wins":          {[]cve.AssetHit{hit("tests/go.mod", false), hit("go.mod", false)}, true, true, "", cve.P1, cve.P1},
		"mixed: dev beats test folder": {[]cve.AssetHit{hit("tests/go.mod", false), hit("package-lock.json", true)}, true, true, "", cve.P2, cve.P2},
		"test fixture, exploited":      {[]cve.AssetHit{hit("internal/rpcplugin/testdata/catshout/go.mod", false)}, false, true, "", cve.P4, cve.P4},
	} {
		f := Facts{InInventory: c.held, KEV: c.kev, Affected: cve.Yes, Reachable: c.reach, Class: classOf(c.assets)}
		if hi, lo := Bounds(f); hi != c.highest || lo != c.lowest {
			t.Errorf("%s: Bounds = %s..%s, want %s..%s", name, hi, lo, c.highest, c.lowest)
		}
	}
}

func TestClassOf(t *testing.T) {
	hit := func(source string, affected cve.Tri) cve.AssetHit {
		return cve.AssetHit{Source: source, Affected: affected}
	}
	dev := func(source string) cve.AssetHit {
		return cve.AssetHit{Source: source, Affected: cve.Yes, Dev: true}
	}
	for name, c := range map[string]struct {
		assets []cve.AssetHit
		want   Class
	}{
		"template dir":                   {[]cve.AssetHit{hit("internal/agent/template/uv.lock", cve.Yes)}, Template},
		"any case, nested":               {[]cve.AssetHit{hit("Examples/a/b/package-lock.json", cve.Unknown)}, Template},
		"scaffold, samples, templates":   {[]cve.AssetHit{hit("scaffold/go.mod", cve.Yes), hit("samples/x/requirements.txt", cve.Yes), hit("templates/go.mod", cve.Yes)}, Template},
		"repository root":                {[]cve.AssetHit{hit("go.mod", cve.Yes)}, Product},
		"a word inside a name":           {[]cve.AssetHit{hit("internal/templating/go.mod", cve.Yes), hit("internal/testing/go.mod", cve.Yes)}, Product},
		"declared, not scanned":          {[]cve.AssetHit{hit("", cve.Yes)}, Product},
		"image named like a folder":      {[]cve.AssetHit{hit("image:ghcr.io/acme/examples/web@1.0", cve.Yes)}, Product},
		"also in product code":           {[]cve.AssetHit{hit("template/uv.lock", cve.Yes), hit("go.mod", cve.Unknown)}, Product},
		"product copy is fixed":          {[]cve.AssetHit{hit("template/uv.lock", cve.Yes), hit("go.mod", cve.No)}, Template},
		"nothing affected: the held one": {[]cve.AssetHit{hit("template/uv.lock", cve.No)}, Template},
		"nothing affected, product held": {[]cve.AssetHit{hit("template/uv.lock", cve.No), hit("go.mod", cve.No)}, Product},
		"dev dependency":                 {[]cve.AssetHit{dev("frontend/package-lock.json")}, Dev},
		"dev and runtime copies":         {[]cve.AssetHit{dev("frontend/package-lock.json"), hit("go.mod", cve.Yes)}, Product},
		"test folders, any case":         {[]cve.AssetHit{hit("Tests/go.mod", cve.Yes), hit("a/test/x/package-lock.json", cve.Yes), hit("fixtures/uv.lock", cve.Yes), hit("src/__tests__/package-lock.json", cve.Yes), hit("spec/requirements.txt", cve.Yes)}, Test},
		"test folder beats template":     {[]cve.AssetHit{hit("examples/app/tests/requirements.txt", cve.Yes)}, Test},
		"test folder beats dev":          {[]cve.AssetHit{dev("tests/package-lock.json")}, Test},
	} {
		if got := classOf(c.assets); got != c.want {
			t.Errorf("%s: classOf = %q, want %q", name, got, c.want)
		}
	}
}
