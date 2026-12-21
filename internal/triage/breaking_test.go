// The breaking-change verdict with a fake model and release notes recorded from github.com on 10 December 2026 (testdata/release_*.txt).

package triage

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
)

// notes serves one recorded release page for any release URL and nothing
// for a CVE's own references. It keeps the URLs it was asked for.
type notes struct {
	text string
	urls []string
}

func (n *notes) Advisories(_ context.Context, refs []cve.Reference, _ string) []cve.Document {
	if len(refs) == 0 || !strings.Contains(refs[0].URL, "/releases/tag/") || n.text == "" {
		return nil
	}
	for _, r := range refs {
		n.urls = append(n.urls, r.URL)
	}
	return []cve.Document{{URL: refs[0].URL, Text: n.text}}
}

func recorded(t *testing.T, name string) *notes {
	t.Helper()
	b, err := os.ReadFile("testdata/release_" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return &notes{text: string(b)}
}

func breakingJSON(verdict, quote, change string) string {
	return `{"breaking":"` + verdict + `","quotes":["` + quote + `"],"must_change":"` + change + `"}`
}

// lib is a scanned package at `from` that OSV says is fixed in `to`.
func lib(eco, from, to string) (match.Asset, *osv.Index) {
	a := pkg(eco, "flask", from)
	return a, osv.NewIndex([]osv.Vuln{{Repo: a.Repo, Source: a.Source, Package: "flask", Version: from, Ecosystem: eco, Name: "flask",
		ID: "GHSA-aaaa-bbbb-cccc", CVEs: []string{other.ID}, Fixed: to, Repository: "https://github.com/pallets/flask"}})
}

func breakingRun(t *testing.T, eco, from, to, answer string, n Fetcher) (cve.Result, *fakeLLM) {
	t.Helper()
	a, ix := lib(eco, from, to)
	llm := goodLLM(0.9, "P2")
	llm.answers["breaking"] = []string{answer}
	return run(t, setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: n}, other), llm
}

const (
	quoteRemoved = "removes previously deprecated code"                 // in the Flask 3.0.0 notes
	quoteFixOnly = "This is a fix release for the 3.1.x feature branch" // in the Jinja 3.1.3 notes
)

func TestBreakingVerdict(t *testing.T) {
	flask, jinja := "flask_3.0.0", "jinja2_3.1.3"
	for name, c := range map[string]struct {
		eco, from, to string
		notes         string // recorded page; "" for none
		answer        string
		want          cve.Breaking
		by            string
		reason        string
		asked         int
	}{
		"rules alone: same major":            {"pypi", "3.1.2", "3.1.3", "", "", cve.BreakNo, "rules", "no release page for 3.1.3 could be fetched", 0},
		"unknown to yes, with a real quote":  {"pypi", "2023.7.22", "2024.2.2", flask, breakingJSON("yes", quoteRemoved, "Stop using the removed names."), cve.BreakYes, "model", "to change: Stop using the removed names.", 1},
		"unknown to no":                      {"pypi", "2023.7.22", "2024.2.2", jinja, breakingJSON("no", quoteFixOnly, ""), cve.BreakNo, "model", quoteFixOnly, 1},
		"likely to no":                       {"pypi", "0.3.5", "0.4.0", jinja, breakingJSON("no", quoteFixOnly, ""), cve.BreakNo, "model", quoteFixOnly, 1},
		"likely to yes":                      {"pypi", "0.3.5", "0.4.0", flask, breakingJSON("yes", quoteRemoved, ""), cve.BreakYes, "model", quoteRemoved, 1},
		"no becomes likely, never yes":       {"pypi", "2.3.3", "2.4.0", flask, breakingJSON("yes", quoteRemoved, ""), cve.BreakLikely, "model", quoteRemoved, 1},
		"no stays no":                        {"pypi", "3.1.2", "3.1.3", jinja, breakingJSON("no", quoteFixOnly, ""), cve.BreakNo, "rules", "they change nothing", 1},
		"major cleared by the notes: likely": {"pypi", "2.3.3", "3.0.0", jinja, breakingJSON("no", quoteFixOnly, ""), cve.BreakLikely, "model", quoteFixOnly, 1},
		"major confirmed stays yes":          {"pypi", "2.3.3", "3.0.0", flask, breakingJSON("yes", quoteRemoved, ""), cve.BreakYes, "rules", "major version 2 to 3", 1},
		"major, fabricated quote: stays yes": {"pypi", "2.3.3", "3.0.0", jinja, breakingJSON("no", "No breaking changes in this release", ""), cve.BreakYes, "rules", "quotes are not in them", 1},
		"fabricated quote":                   {"pypi", "0.3.5", "0.4.0", jinja, breakingJSON("no", "No breaking changes in this release", ""), cve.BreakLikely, "rules", "answer was unclear or its quotes are not in them", 1},
		"quote is only the package name":     {"pypi", "0.3.5", "0.4.0", flask, breakingJSON("yes", "Flask", ""), cve.BreakLikely, "rules", "unclear", 1},
		"no quote":                           {"pypi", "0.3.5", "0.4.0", jinja, `{"breaking":"no","quotes":[],"must_change":""}`, cve.BreakLikely, "rules", "unclear", 1},
		"unclear":                            {"pypi", "0.3.5", "0.4.0", jinja, breakingJSON("unclear", quoteFixOnly, ""), cve.BreakLikely, "rules", "unclear", 1},
		"not JSON":                           {"pypi", "0.3.5", "0.4.0", jinja, "no, it is fine", cve.BreakLikely, "rules", "unclear", 1},
	} {
		n := &notes{}
		if c.notes != "" {
			n = recorded(t, c.notes)
		}
		res, llm := breakingRun(t, c.eco, c.from, c.to, c.answer, n)
		r := res.Remediation
		if r == nil || len(r.Assets) != 1 {
			t.Fatalf("%s: remediation %+v", name, r)
		}
		f := r.Assets[0]
		if f.Breaking != c.want || f.BreakingDecidedBy != c.by || !strings.Contains(strings.Join(f.BreakingReasons, "; "), c.reason) || llm.calls["breaking"] != c.asked {
			t.Errorf("%s: %s by %s %v, %d questions; want %s by %s with %q", name, f.Breaking, f.BreakingDecidedBy, f.BreakingReasons, llm.calls["breaking"], c.want, c.by, c.reason)
		}
		// The suggested step carries the same verdict, and a breaking fix is not a bump.
		if r.Breaking != f.Breaking || (r.Action == cve.ActionCodeChanges) != (c.want == cve.BreakYes) {
			t.Errorf("%s: top %s, action %s", name, r.Breaking, r.Action)
		}
		// The verdict never moves the priority: the fake model said P2 every time.
		if res.Decision.Priority != cve.P2 {
			t.Errorf("%s: priority %s", name, res.Decision.Priority)
		}
	}
}

func TestBreakingReadsOnlyTheFixedVersionsReleasePage(t *testing.T) {
	n := recorded(t, "jinja2_3.1.3")
	_, llm := breakingRun(t, "pypi", "0.3.5", "0.4.0", breakingJSON("no", quoteFixOnly, ""), n)
	if strings.Join(n.urls, " ") != "https://github.com/pallets/flask/releases/tag/v0.4.0 https://github.com/pallets/flask/releases/tag/0.4.0" {
		t.Errorf("fetched %v", n.urls)
	}
	// The package and versions are facts; the notes are fenced as untrusted.
	asked := false
	for _, q := range llm.users {
		if strings.HasPrefix(q, `FACTS {"ecosystem":"pypi","from":"0.3.5","package":"flask","to":"0.4.0"}`) && strings.Contains(q, "<<<SOURCE release notes>>>\nThis is a fix release") {
			asked = true
		}
	}
	if !asked {
		t.Errorf("questions %q", llm.users)
	}
}

// The verdict informs the action only: the priority decision is not shown it.
func TestDecisionIsNotShownTheBreakingVerdict(t *testing.T) {
	llm := goodLLM(0.9, "P1")
	res := run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{scanned}, reach: finding(acme.ID, "billing", cve.Yes)}, acme)
	if res.Remediation == nil || res.Remediation.Breaking != cve.BreakNo || len(res.Remediation.Assets) != 1 || llm.calls["decide"] != 1 {
		t.Fatalf("remediation %+v, %d decide calls", res.Remediation, llm.calls["decide"])
	}
	if last := llm.users[len(llm.users)-1]; !strings.Contains(last, `"remediation"`) || strings.Contains(last, "breaking") {
		t.Errorf("decide prompt: %s", last)
	}
}

func TestBreakingWithoutNotes(t *testing.T) {
	a, ix := lib("pypi", "0.3.5", "0.4.0")
	// Switched off: nothing is fetched and the model is not asked.
	llm := goodLLM(0.9, "P2")
	res := run(t, setup{llm: llm, assets: []match.Asset{a}, vulns: ix}, other)
	if f := res.Remediation.Assets[0]; f.Breaking != cve.BreakLikely || !strings.Contains(strings.Join(f.BreakingReasons, "; "), "switched off") || llm.calls["breaking"] != 0 {
		t.Errorf("off: %+v", f)
	}
	// A tag with no release: GitHub's page holds the tag's commit message, not notes (lodash 4.17.21, seen live).
	tagOnly := &notes{text: "Release 4.17.21 · lodash/lodash · GitHub ... View all tags bnjmnt4n tagged this 20 Feb 15:33 Bump to v4.17.21 Assets 2"}
	llm.answers["breaking"] = []string{breakingJSON("no", "Bump to v4.17.21", "")}
	res = run(t, setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: tagOnly}, other)
	if f := res.Remediation.Assets[0]; f.Breaking != cve.BreakLikely || !strings.Contains(strings.Join(f.BreakingReasons, "; "), "no release page") || llm.calls["breaking"] != 0 {
		t.Errorf("tag only: %+v", f)
	}
	// No repository known: the advisory named none and the package is not a Go module on GitHub.
	// Another package's repository is not ours.
	ix = osv.NewIndex([]osv.Vuln{{Repo: a.Repo, Source: a.Source, Package: "flask", Version: "0.3.5", Ecosystem: "pypi", ID: "GHSA-aaaa-bbbb-cccc", CVEs: []string{other.ID}, Fixed: "0.4.0"},
		{Repo: a.Repo, Source: a.Source, Package: "quart", Version: "0.1.0", Ecosystem: "pypi", ID: "GHSA-aaaa-bbbb-cccc", CVEs: []string{other.ID}, Repository: "https://github.com/pallets/quart"}})
	n := recorded(t, "jinja2_3.1.3")
	res = run(t, setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: n}, other)
	if f := res.Remediation.Assets[0]; !strings.Contains(strings.Join(f.BreakingReasons, "; "), "no GitHub repository is known") || len(n.urls) != 0 {
		t.Errorf("no repository: %+v, fetched %v", f, n.urls)
	}
	// A Go module on GitHub is its own repository.
	mod := match.Asset{Name: "shop/go.mod:github.com/acme/lib/sub@0.3.5", Product: "lib", Version: "0.3.5", Ecosystem: "go", Package: "github.com/acme/lib/sub", Source: "go.mod", Repo: "shop"}
	ix = osv.NewIndex([]osv.Vuln{{Repo: "shop", Source: "go.mod", Package: mod.Package, Version: "0.3.5", Ecosystem: "Go", ID: "GO-2026-0001", CVEs: []string{other.ID}, Fixed: "0.4.0"}})
	run(t, setup{llm: llm, assets: []match.Asset{mod}, vulns: ix, notes: n}, other)
	if len(n.urls) != 2 || n.urls[0] != "https://github.com/acme/lib/releases/tag/v0.4.0" {
		t.Errorf("Go module: fetched %v", n.urls)
	}
}

func TestBreakingAnswerIsCached(t *testing.T) {
	a, ix := lib("pypi", "0.3.5", "0.4.0")
	llm := goodLLM(0.9, "P2")
	llm.answers["breaking"] = []string{breakingJSON("no", quoteFixOnly, "")}
	n := recorded(t, "jinja2_3.1.3")
	p := setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: n}.pipeline(t)
	for i := 0; i < 2; i++ {
		res, _, err := p.Run(context.Background(), other)
		if err != nil || res.Remediation.Assets[0].Breaking != cve.BreakNo || res.Remediation.Assets[0].BreakingDecidedBy != "model" {
			t.Fatalf("run %d: %+v, %v", i, res.Remediation, err)
		}
	}
	if llm.calls["breaking"] != 1 || len(n.urls) != 2 {
		t.Errorf("%d questions, %d fetches for one package step", llm.calls["breaking"], len(n.urls))
	}
}

// A pipeline rebuilt after a graph load, handed the same Cache, reuses the
// answers of the one before: they do not depend on the graph.
func TestCachedAnswersSurviveARebuild(t *testing.T) {
	a, ix := lib("pypi", "0.3.5", "0.4.0")
	llm := goodLLM(0.9, "P2")
	llm.answers["breaking"] = []string{breakingJSON("no", quoteFixOnly, "")}
	first := setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: recorded(t, "jinja2_3.1.3")}.pipeline(t)
	asked := func(p *Pipeline) int {
		t.Helper()
		if _, _, err := p.Run(context.Background(), other); err != nil {
			t.Fatal(err)
		}
		return llm.calls["breaking"]
	}
	if n := asked(first); n != 1 {
		t.Fatalf("%d questions", n)
	}
	if n := asked(New(first.d, first.o)); n != 1 {
		t.Errorf("rebuilt with the same cache: %d questions, want the cached answer", n)
	}
}

// answerTable stands in for the answer_cache table: sink writes the answers a
// Run returns, as triage.answers and sink_answers.yaml do; err fails every read.
type answerTable struct {
	rows map[string][]byte
	err  error
}

func (a *answerTable) Answer(_ context.Context, kind, key string) ([]byte, error) {
	return a.rows[kind+"/"+key], a.err
}

func (a *answerTable) sink(answers []cve.Answer) {
	for _, x := range answers {
		a.rows[x.Kind+"/"+x.Key] = x.Value
	}
}

// Replicas keep their own in-process cache and share the table: a second
// replica reuses the first one's answer without a model call. Another verify
// model asks again, and a failed read is a miss, not a failed record.
func TestAnswersAreSharedAcrossReplicas(t *testing.T) {
	a, ix := lib("pypi", "0.3.5", "0.4.0")
	llm := goodLLM(0.9, "P2")
	llm.answers["breaking"] = []string{breakingJSON("no", quoteFixOnly, "")}
	table := &answerTable{rows: map[string][]byte{}}
	base := setup{llm: llm, assets: []match.Asset{a}, vulns: ix, notes: recorded(t, "jinja2_3.1.3")}.pipeline(t)
	replica := func(verifyModel string) cve.Result {
		t.Helper()
		d, o := base.d, base.o
		d.Cache, d.Answers, o.VerifyModel = &Cache{}, table, verifyModel
		res, _, err := New(d, o).Run(context.Background(), other)
		if err != nil || res.Remediation.Assets[0].Breaking != cve.BreakNo || res.Remediation.Assets[0].BreakingDecidedBy != "model" {
			t.Fatalf("%+v, %v", res.Remediation, err)
		}
		return res
	}
	first := replica("")
	if llm.calls["breaking"] != 1 || !slices.ContainsFunc(first.Answers, func(x cve.Answer) bool {
		return x.Kind == "breaking" && x.Model == "test-model" && x.PromptVersion == BreakingPromptVersion
	}) {
		t.Fatalf("%d questions, answers to share %+v", llm.calls["breaking"], first.Answers)
	}
	table.sink(first.Answers)
	if second := replica(""); llm.calls["breaking"] != 1 || len(second.Answers) != 0 {
		t.Errorf("second replica: %d questions, %d new answers; want the shared one reused", llm.calls["breaking"], len(second.Answers))
	}
	if replica("other-model"); llm.calls["breaking"] != 2 {
		t.Errorf("another verify model: %d questions, want a new one", llm.calls["breaking"])
	}
	table.err = errors.New("connection refused")
	if replica(""); llm.calls["breaking"] != 3 {
		t.Errorf("table down: %d questions, want the model asked", llm.calls["breaking"])
	}
}

// The stored key changes with the model and with the prompt version, so
// neither reuses an answer given by another.
func TestAnswerKeyHoldsModelAndPrompt(t *testing.T) {
	p := New(Deps{}, Options{Model: "m"})
	bumped := p.breaks
	bumped.prompt += "-next"
	verifier := New(Deps{}, Options{Model: "m", VerifyModel: "v"})
	key := p.answerKey(p.breaks, "k")
	if key != New(Deps{}, Options{Model: "m"}).answerKey(p.breaks, "k") || key == p.answerKey(bumped, "k") || key == verifier.answerKey(verifier.breaks, "k") {
		t.Error("the key must be the same for the same model and prompt and differ for any other")
	}
}

// Each asset gets its own verdict: the same package at two versions can be
// a patch for one and a major bump for the other.
func TestBreakingIsPerAsset(t *testing.T) {
	old, cur := pkg("npm", "flask", "1.9.0"), pkg("npm", "flask", "2.3.3")
	entry := func(a match.Asset, fixed string) osv.Vuln {
		return osv.Vuln{Repo: a.Repo, Source: a.Source, Package: "flask", Version: a.Version, Ecosystem: "npm", ID: "GHSA-aaaa-bbbb-cccc", CVEs: []string{other.ID}, Fixed: fixed}
	}
	res := run(t, setup{llm: goodLLM(0.9, "P2"), assets: []match.Asset{cur, old}, vulns: osv.NewIndex([]osv.Vuln{entry(cur, "2.3.4"), entry(old, "2.3.4")})}, other)
	r := res.Remediation
	if len(r.Assets) != 2 || r.Assets[0].Breaking != cve.BreakNo || r.Assets[1].Breaking != cve.BreakYes || r.Assets[1].From != "1.9.0" {
		t.Fatalf("assets %+v", r.Assets)
	}
	// OSV names a fix in the old asset's own major: that one is used for it.
	res = run(t, setup{llm: goodLLM(0.9, "P2"), assets: []match.Asset{cur, old}, vulns: osv.NewIndex([]osv.Vuln{entry(cur, "2.3.4"), entry(old, "1.9.5")})}, other)
	if f := res.Remediation.Assets[1]; f.To != "1.9.5" || f.Breaking != cve.BreakNo {
		t.Errorf("fix in the asset's own major: %+v", f)
	}
	if r.From != "2.3.3" || r.Breaking != cve.BreakNo || r.Action != cve.ActionBump {
		t.Errorf("suggested step %+v", r)
	}
}

func TestCombineBreaking(t *testing.T) {
	for _, c := range []struct {
		rules   cve.Breaking
		model   string
		want    cve.Breaking
		byModel bool
	}{
		{cve.BreakYes, "no", cve.BreakLikely, true},
		{cve.BreakYes, "yes", cve.BreakYes, false},
		{cve.BreakNo, "yes", cve.BreakLikely, true},
		{cve.BreakNo, "no", cve.BreakNo, false},
		{cve.BreakLikely, "yes", cve.BreakYes, true},
		{cve.BreakLikely, "no", cve.BreakNo, true},
		{cve.BreakUnknown, "yes", cve.BreakYes, true},
		{cve.BreakUnknown, "no", cve.BreakNo, true},
	} {
		if got, by := combineBreaking(c.rules, c.model); got != c.want || by != c.byModel {
			t.Errorf("rules %s, model %s: %s (by model %v), want %s", c.rules, c.model, got, by, c.want)
		}
	}
}
