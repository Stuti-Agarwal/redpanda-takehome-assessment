// The close-name step with a fake model: which pairs are asked about, what each answer does to the match, and the guards around a "yes".

package triage

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/fix"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
)

const quoteNext = "The npm packages next and protobufjs are affected"

// advisoryFor is a CVE whose publisher calls the product by `product`.
func advisoryFor(product string) cve.Record {
	return cve.Record{ID: "CVE-2026-10003", Affected: []cve.Affected{{Vendor: "vercel", Product: product}}, Signals: cve.Signals{CVSSScore: 9.8},
		Description: "A flaw in " + product + " allows remote code execution. " + quoteNext + ". " + quoteAffected + ". " + quoteFixed + "."}
}

func pkg(eco, name, version string) match.Asset {
	return match.Asset{Name: "shop/web/package-lock.json:" + name + "@" + version, Product: name, Version: version, Ecosystem: eco,
		Package: name, Source: "web/package-lock.json", Repo: "shop"}
}

// linkLLM extracts `product` and gives `answer` to every same-package question.
func linkLLM(product, answer string) *fakeLLM {
	l := goodLLM(0.9, "P2")
	l.answers["extract"] = []string{extractionJSON(product, 0.9, "5.3.50")}
	l.answers["route"] = []string{`{"asset_class":"oss_package","confidence":0.9}`}
	l.answers["link"] = []string{answer}
	return l
}

// answer is the model's answer for the name with the given id.
func answer(id int, verdict, quote string) string {
	return fmt.Sprintf(`{"id":%d,"same_package":"%s","quote":"%s"}`, id, verdict, quote)
}

// answers wraps one answer per name into the batched reply.
func answers(list ...string) string { return `{"answers":[` + strings.Join(list, ",") + `]}` }

func yes(quote string) string { return answers(answer(1, "yes", quote)) }

// quoteNo is in every advisoryFor text: a "no" must quote the sources too.
const quoteNo = "allows remote code execution"

var (
	no      = answers(answer(1, "no", quoteNo))
	unclear = answers(answer(1, "unclear", ""))
)

func TestModelLinksACloseName(t *testing.T) {
	for product, name := range map[string]string{"Next.js": "next", "protobuf.js": "protobufjs"} {
		llm := linkLLM(product, yes(quoteNext))
		res := run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{pkg("npm", name, "5.3.10")}}, advisoryFor(product))
		if len(res.Match.Assets) != 1 || llm.calls["link"] != 1 {
			t.Fatalf("%s: assets %+v, %d questions", product, res.Match.Assets, llm.calls["link"])
		}
		a, c := res.Match.Assets[0], res.Match.NameChecks[0]
		if a.Package != name || a.LinkedBy != "model" || a.NameOnly || a.Affected != cve.Yes || res.Status != cve.StatusPublished {
			t.Errorf("%s: asset %+v, status %s (%s)", product, a, res.Status, res.ReviewReason)
		}
		if c != (cve.NameCheck{Product: product, Ecosystem: "npm", Package: name, Verdict: "yes", By: "model", Quote: quoteNext}) {
			t.Errorf("%s: check %+v", product, c)
		}
		// Only ecosystem and exact name go to the model as facts.
		if q := llm.users[len(llm.users)-2]; !strings.HasPrefix(q, `FACTS {"packages":[{"id":1,"advisory_product":"`+product+`","ecosystem":"npm","package":"`+name+`"}]}`) {
			t.Errorf("%s: question %q", product, q[:120])
		}
		if r := res.Remediation; r == nil || r.Action != cve.ActionBump || r.From != "5.3.10" || r.To != "5.3.50" {
			t.Errorf("%s: remediation %+v", product, r)
		}
	}
}

// A product named for its project ("Apache Tomcat", "Spring Framework")
// shares no stem with the Maven package that ships it, so before the
// first-word candidates the model was never asked and the CVE came out as
// "not in inventory" (dev rows CVE-2026-101296 and CVE-2026-41840). The
// record's vendor must own the package (match.Inventory.Candidates).
func TestModelIsAskedAboutAPackageOfTheProject(t *testing.T) {
	for product, coord := range map[string]string{
		"Apache Tomcat":    "org.apache.tomcat.embed:tomcat-embed-core",
		"Spring Framework": "org.springframework:spring-core",
	} {
		quote := "Maven users should upgrade the package " + coord
		asset := pkg("maven", coord, "5.3.10")
		asset.Product = coord[strings.LastIndex(coord, ":")+1:]
		rec := advisoryFor(product)
		other := run(t, setup{llm: linkLLM(product, yes(quote)), assets: []match.Asset{asset}}, rec)
		if len(other.Match.NameChecks) != 0 {
			t.Errorf("%s under vendor vercel: checks %+v", product, other.Match.NameChecks)
		}
		rec.Affected[0].Vendor = strings.Fields(product)[0]
		rec.Description += " " + quote + "."
		llm := linkLLM(product, yes(quote))
		res := run(t, setup{llm: llm, assets: []match.Asset{asset}}, rec)
		if llm.calls["link"] != 1 || len(res.Match.NameChecks) != 1 || res.Match.NameChecks[0].Package != coord {
			t.Fatalf("%s: %d questions, checks %+v", product, llm.calls["link"], res.Match.NameChecks)
		}
		if a := res.Match.Assets; len(a) != 1 || a[0].LinkedBy != "model" || a[0].Affected != cve.Yes {
			t.Errorf("%s: assets %+v", product, a)
		}
	}
}

// A "no" for a package found only by its first word stands only when the
// sources name the package; otherwise a person decides, and the demoted
// answer is not reused for the next CVE.
func TestFirstWordNoGoesToReview(t *testing.T) {
	for product, coord := range map[string]string{
		"Apache Tomcat":    "org.apache.tomcat.embed:tomcat-embed-core",
		"Spring Framework": "org.springframework:spring-core",
	} {
		asset := pkg("maven", coord, "5.3.10")
		asset.Product = coord[strings.LastIndex(coord, ":")+1:]
		llm := linkLLM(product, no)
		p := setup{llm: llm, assets: []match.Asset{asset}}.pipeline(t)
		for n, named := range []bool{true, false, false} {
			rec := advisoryFor(product)
			rec.ID = fmt.Sprintf("CVE-2026-1000%d", n)
			rec.Affected[0].Vendor = strings.Fields(product)[0]
			if named {
				rec.Description += " Maven users should upgrade " + coord + "."
			}
			res, _, err := p.Run(context.Background(), rec)
			if err != nil {
				t.Fatal(err)
			}
			c := res.Match.NameChecks
			if len(c) != 1 || !c[0].FirstWord || llm.calls["link"] != n+1 {
				t.Fatalf("%s, CVE %d: %d questions, checks %+v", product, n, llm.calls["link"], c)
			}
			if named && (c[0].Verdict != "no" || strings.Contains(res.ReviewReason, "possible match")) {
				t.Errorf("%s, package named: verdict %s, status %s, reason %q", product, c[0].Verdict, res.Status, res.ReviewReason)
			}
			if !named && (c[0].Verdict != "unclear" || res.Status != cve.StatusReview || !strings.Contains(res.ReviewReason, "possible match not confirmed: "+coord)) {
				t.Errorf("%s, package not named: verdict %s, status %s, reason %q", product, c[0].Verdict, res.Status, res.ReviewReason)
			}
			// Unsettled, the package the vendor owns stays in the match name-only,
			// judged by version, so the CVE does not read "not in inventory".
			if a := res.Match.Assets; !named && (!res.Match.InInventory || len(a) != 1 || a[0].LinkedBy != "name_only" || a[0].Affected != cve.Yes) {
				t.Errorf("%s, package not named: match %+v", product, res.Match)
			}
			if named && len(res.Match.Assets) != 0 {
				t.Errorf("%s, package named: a rejected package stayed in %+v", product, res.Match.Assets)
			}
		}
		// On KEV, a held asset is P1 whatever its version, so an unsettled
		// package outside the affected range stays out of the match.
		fixed := pkg("maven", coord, "5.3.60")
		fixed.Product = asset.Product
		rec := advisoryFor(product)
		rec.Affected[0].Vendor = strings.Fields(product)[0]
		res := run(t, setup{llm: linkLLM(product, no), kev: fakeKEV{listed: true}, assets: []match.Asset{fixed}}, rec)
		if c := res.Match.NameChecks; len(c) != 1 || c[0].Verdict != "unclear" || len(res.Match.Assets) != 0 || res.Decision.Priority == cve.P1 {
			t.Errorf("%s, KEV, fixed version: checks %+v, assets %+v, priority %s", product, c, res.Match.Assets, res.Decision.Priority)
		}
	}
}

// "yes" links the package and nothing more: a version outside the affected
// range is still not affected.
func TestModelYesDoesNotDecideAffected(t *testing.T) {
	res := run(t, setup{llm: linkLLM("Next.js", yes(quoteNext)), assets: []match.Asset{pkg("npm", "next", "5.3.60")}}, advisoryFor("Next.js"))
	if a := res.Match.Assets[0]; a.LinkedBy != "model" || a.Affected != cve.No || res.Match.Affected != cve.No || res.Decision.Priority != cve.P4 {
		t.Errorf("asset %+v, match %s, priority %s", a, res.Match.Affected, res.Decision.Priority)
	}
}

func TestModelRejectsALookAlike(t *testing.T) {
	for product, name := range map[string]string{"request": "requests", "color": "colors", "protobuf.js": "protobufjs"} {
		llm := linkLLM(product, no)
		res := run(t, setup{llm: llm, assets: []match.Asset{pkg("npm", name, "5.3.10")}}, advisoryFor(product))
		if res.Match.InInventory || len(res.Match.Assets) != 0 || llm.calls["link"] != 1 || res.Decision.Priority != cve.P4 {
			t.Errorf("%s: match %+v, %d questions, priority %s", product, res.Match, llm.calls["link"], res.Decision.Priority)
		}
		// Rejected, and on record. A stem match keeps a "no" even when the
		// sources never name the package (request, color): only a first-word
		// candidate is demoted.
		if c := res.Match.NameChecks; len(c) != 1 || c[0].Verdict != "no" || c[0].Package != name || c[0].FirstWord {
			t.Errorf("%s: checks %+v", product, res.Match.NameChecks)
		}
		if strings.Contains(res.ReviewReason, "possible match") {
			t.Errorf("%s: a rejected name went to review: %s", product, res.ReviewReason)
		}
	}
}

// Anything short of a supported yes or a no is a possible match: listed,
// sent to review, never linked.
func TestUnsettledNameGoesToReview(t *testing.T) {
	for name, llm := range map[string]*fakeLLM{
		"unclear":                   linkLLM("Next.js", unclear),
		"quote not in the sources":  linkLLM("Next.js", yes("the next package on npm is the affected one")),
		"quote without our package": linkLLM("Next.js", yes("Versions before 5.3.50 are affected")),
		"quote is only the name":    linkLLM("Next.js", yes("next")),
		"not JSON":                  linkLLM("Next.js", "yes, same thing"),
		"a value outside the list":  linkLLM("Next.js", answers(answer(1, "probably", quoteNext))),
		"no answer for the name":    linkLLM("Next.js", answers(answer(2, "yes", quoteNext))),
	} {
		res := run(t, setup{llm: llm, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor("Next.js"))
		if res.Status != cve.StatusReview || !strings.Contains(res.ReviewReason, "possible match not confirmed: next (npm) for Next.js") {
			t.Errorf("%s: status %s reason %q", name, res.Status, res.ReviewReason)
		}
		if len(res.Match.Assets) != 0 || len(res.Match.NameChecks) != 1 || res.Match.NameChecks[0].Verdict != "unclear" {
			t.Errorf("%s: match %+v", name, res.Match)
		}
		// Asked twice, and both reasons kept.
		if n := res.Match.NameChecks[0].Note; llm.calls["link"] != 2 || !strings.HasPrefix(n, "first answer: ") || !strings.Contains(n, "; recheck: ") {
			t.Errorf("%s: %d questions, note %q", name, llm.calls["link"], n)
		}
	}
	// "protobuf.js" in a quote does not name the package protobufjs.
	res := run(t, setup{llm: linkLLM("protobuf.js", yes("A flaw in protobuf.js allows remote code execution")), assets: []match.Asset{pkg("npm", "protobufjs", "5.3.10")}}, advisoryFor("protobuf.js"))
	if c := res.Match.NameChecks[0]; c.Verdict != "unclear" || !strings.Contains(c.Note, "does not name the package protobufjs") {
		t.Errorf("quote names the product only: %+v", c)
	}
	// A loose match that was already there (protobuf.js and protobufjs) stays, marked name-only.
	res = run(t, setup{llm: linkLLM("protobuf.js", unclear), assets: []match.Asset{pkg("npm", "protobufjs", "5.3.10")}}, advisoryFor("protobuf.js"))
	if res.Status != cve.StatusReview || len(res.Match.Assets) != 1 || res.Match.Assets[0].LinkedBy != "name_only" {
		t.Errorf("loose match: status %s assets %+v", res.Status, res.Match.Assets)
	}
}

// A yes must name the package as a package: "YAML files" uses the name of
// the pypi package yaml as a word (the wrong yes in the link-v3 pairs eval).
// A PyPI package in pypiImports is also named by the module it installs.
func TestYesNeedsThePackageNamedAsAPackage(t *testing.T) {
	sources := []Source{{Name: "advisory", Text: "A vulnerability in the full_load method allows arbitrary code execution when processing untrusted YAML files. " +
		"Upgrade with pip install yaml. Fixed in yaml 5.4.1, see pkg:pypi/yaml@5.4.1. The yaml 5 branch is affected. " +
		"Code that runs import yaml and calls full_load is exposed. Upgrade with pip install PyYAML. Code that runs import PIL is exposed."}}
	for _, c := range []struct{ eco, pkg, quote, want string }{
		{"pypi", "yaml", "processing untrusted YAML files", "unclear"},
		{"pypi", "yaml", "The yaml 5 branch is affected", "unclear"}, // a bare number is not a version
		{"pypi", "yaml", "Upgrade with pip install yaml", "yes"},
		{"pypi", "yaml", "Fixed in yaml 5.4.1", "yes"},
		{"pypi", "yaml", "Fixed in yaml 5.4.1, see pkg:pypi/yaml@5.4.1", "yes"},
		{"pypi", "PyYAML", "Code that runs import yaml and calls full_load", "yes"}, // the module, through pypiImports
		{"pypi", "PyYAML", "processing untrusted YAML files", "unclear"},            // the module, but only as a word
		{"pypi", "PyYAML", "Upgrade with pip install PyYAML", "yes"},
		{"pypi", "Pillow", "Code that runs import PIL is exposed", "yes"},
		{"npm", "pillow", "Code that runs import PIL is exposed", "unclear"}, // the table is for PyPI only
	} {
		got, _, note := judgeLink(linkAnswer{ID: 1, SamePackage: "yes", Quote: c.quote}, c.eco, c.pkg, sources)
		if got != c.want {
			t.Errorf("%s %q: %s (%s), want %s", c.pkg, c.quote, got, note, c.want)
		}
	}
}

// A first yes the package-context check rejects goes to review with the
// package, what the check found and the recheck's answer, unless the
// recheck gives a yes that passes the guards: never linked, never dropped.
// "A flaw in Next.js" names next only as a word.
func TestRejectedFirstYesGoesToReview(t *testing.T) {
	for name, c := range map[string]struct {
		product, recheck, said string
		kev, kept              bool // kept: an exact name stays in the match, name-only
	}{
		"recheck no":                 {"Next.js", no, "no", false, false},
		"recheck yes, word only too": {"Next.js", yes("A flaw in Next.js allows remote code execution"), "unclear (" + wordOnly("next") + ")", false, false},
		"recheck unclear":            {"Next.js", unclear, "unclear (the model said unclear)", false, false},
		"exact name, recheck no":     {"Next", no, "no", false, true},
		"exact name, exploited, no":  {"Next", no, "no", true, true},
	} {
		llm := linkLLM(c.product, "")
		llm.answers["link"] = []string{yes("A flaw in " + c.product + " allows remote code execution"), c.recheck}
		res := run(t, setup{llm: llm, docs: advisory, kev: fakeKEV{listed: c.kev}, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor(c.product))
		want := reasonRejectedYes + "model linked next (npm) to " + c.product + "; check found 'next' only as a word; recheck said " + c.said
		if res.Status != cve.StatusReview || !strings.Contains(res.ReviewReason, want) {
			t.Errorf("%s: status %s reason %q, want %q", name, res.Status, res.ReviewReason, want)
		}
		if ch := res.Match.NameChecks[0]; llm.calls["link"] != 2 || !RejectedFirstYes(ch) || strings.Contains(res.ReviewReason, reasonUnclearName) {
			t.Errorf("%s: %d questions, check %+v", name, llm.calls["link"], ch)
		}
		if (len(res.Match.Assets) == 1) != c.kept || c.kept && res.Match.Assets[0].LinkedBy != "name_only" {
			t.Errorf("%s: assets %+v", name, res.Match.Assets)
		}
	}
}

// A recheck yes that passes every guard after a word-only first yes links
// the package, marked model_recheck on the check and the asset, and the
// cached answer keeps the mark.
func TestCleanRecheckYesLinksOnRecheck(t *testing.T) {
	first := yes("A flaw in Next.js allows remote code execution")
	llm := linkLLM("Next.js", "")
	llm.answers["link"] = []string{first, yes(quoteNext)}
	res := run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor("Next.js"))
	c := res.Match.NameChecks[0]
	if llm.calls["link"] != 2 || c.Verdict != "yes" || c.By != LinkedOnRecheck || c.Note != "first answer: "+wordOnly("next")+"; recheck: yes" {
		t.Errorf("%d questions, check %+v", llm.calls["link"], c)
	}
	if len(res.Match.Assets) != 1 || res.Match.Assets[0].LinkedBy != LinkedOnRecheck || res.Status != cve.StatusPublished || res.Remediation == nil {
		t.Errorf("assets %+v, status %s (%s), remediation %+v", res.Match.Assets, res.Status, res.ReviewReason, res.Remediation)
	}

	l := linkLLM("Next.js", "")
	l.answers["link"] = []string{first, yes(quoteNext)}
	p := New(Deps{LLM: l}, Options{})
	src := []Source{{Name: "advisory", Text: advisoryFor("Next.js").Description}}
	for range 2 {
		checks := []cve.NameCheck{{Product: "Next.js", Ecosystem: "npm", Package: "next"}}
		if err := p.SamePackages(context.Background(), checks, src); err != nil {
			t.Fatal(err)
		}
		if checks[0].Verdict != "yes" || checks[0].By != LinkedOnRecheck {
			t.Errorf("check %+v", checks[0])
		}
	}
	if l.calls["link"] != 2 {
		t.Errorf("%d questions, want the second ask answered from the cache", l.calls["link"])
	}
}

// The same name with no vendor to compare, on either side, is asked too.
func TestExactNameWithoutVendorIsAsked(t *testing.T) {
	noVendor := advisoryFor("Next")
	noVendor.Affected[0].Vendor = "n/a"
	for name, c := range map[string]struct {
		asset match.Asset
		rec   cve.Record
	}{
		"no vendor in the inventory": {pkg("npm", "next", "5.3.10"), advisoryFor("Next")},
		// Neither the model nor the publisher names a vendor.
		"no vendor in the advisory": {match.Asset{Name: "web/go.mod:acme.example/next@5.3.10", Vendor: "Acme", Product: "next", Version: "5.3.10", Ecosystem: "go", Package: "next", Source: "go.mod", Repo: "web"}, noVendor},
	} {
		asset := c.asset
		llm := linkLLM("Next", yes(quoteNext))
		res := run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{asset}}, c.rec)
		if llm.calls["link"] != 1 || len(res.Match.Assets) != 1 || res.Match.Assets[0].LinkedBy != "model" || res.Status != cve.StatusPublished {
			t.Errorf("%s: %d questions, assets %+v, status %s (%s)", name, llm.calls["link"], res.Match.Assets, res.Status, res.ReviewReason)
		}
		// A "no" takes it out, and the CVE stays quiet.
		res = run(t, setup{llm: linkLLM("Next", no), docs: advisory, assets: []match.Asset{asset}}, c.rec)
		if len(res.Match.Assets) != 0 || res.Status == cve.StatusReview {
			t.Errorf("%s rejected: assets %+v, status %s (%s)", name, res.Match.Assets, res.Status, res.ReviewReason)
		}
		// A "no" with no quote from the sources takes nothing out: the
		// match stays and a person decides.
		res = run(t, setup{llm: linkLLM("Next", answers(answer(1, "no", ""))), docs: advisory, assets: []match.Asset{asset}}, c.rec)
		if len(res.Match.Assets) != 1 || res.Status != cve.StatusReview || !strings.Contains(res.ReviewReason, "possible match not confirmed: next") {
			t.Errorf("%s, unquoted no: assets %+v, status %s (%s)", name, res.Match.Assets, res.Status, res.ReviewReason)
		}
	}
}

// A model "no" on an exact name with no vendor keeps the match only when the
// CVE is known exploited, and sends it to review with that reason first;
// otherwise the package is dropped and the CVE stays quiet. A look-alike is
// dropped either way.
func TestExploitedCVEKeepsARejectedExactName(t *testing.T) {
	for name, c := range map[string]struct {
		product   string
		kev, kept bool
	}{
		"exact name, exploited":     {"Next", true, true},
		"exact name, not exploited": {"Next", false, false},
		"look-alike, exploited":     {"Next.js", true, false},
	} {
		res := run(t, setup{llm: linkLLM(c.product, no), docs: advisory, kev: fakeKEV{listed: c.kev}, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor(c.product))
		if (len(res.Match.Assets) == 1) != c.kept {
			t.Errorf("%s: assets %+v", name, res.Match.Assets)
		}
		switch {
		case c.kept && (res.Status != cve.StatusReview || !strings.HasPrefix(res.ReviewReason, reasonKeptOnKEV+"next (npm) for Next")):
			t.Errorf("%s: status %s (%s)", name, res.Status, res.ReviewReason)
		case c.kept && res.Decision.Priority != cve.P1:
			t.Errorf("%s: priority %s, want P1", name, res.Decision.Priority)
		case !c.kept && (res.Status == cve.StatusReview || strings.Contains(res.ReviewReason, reasonKeptOnKEV)):
			t.Errorf("%s: a rejected name went to review: status %s (%s)", name, res.Status, res.ReviewReason)
		}
	}
}

// One recheck settles a first answer that was unclear; the recheck carries
// the first answer and its reason, as the extraction repair does.
func TestRecheckSettlesAnUnclearAnswer(t *testing.T) {
	llm := linkLLM("Next.js", unclear)
	llm.answers["link"] = []string{unclear, yes(quoteNext)}
	res := run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor("Next.js"))
	c := res.Match.NameChecks[0]
	if llm.calls["link"] != 2 || c.Verdict != "yes" || c.Note != "first answer: the model said unclear; recheck: yes" || res.Status != cve.StatusPublished {
		t.Errorf("%d questions, check %+v, status %s (%s)", llm.calls["link"], c, res.Status, res.ReviewReason)
	}
	if q := llm.users[len(llm.users)-2]; !strings.Contains(q, "<<<SOURCE your previous answer>>>\n"+unclear) {
		t.Errorf("recheck prompt: %q", q[max(0, len(q)-300):])
	}
}

func TestNamesThatAreNeverAsked(t *testing.T) {
	// The publisher's vendor and product both match; only the package name carries an owner.
	owned := pkg("composer", "vercel/widgets", "5.3.10")
	owned.Vendor, owned.Product = "vercel", "widgets"
	for name, s := range map[string]struct {
		product string
		asset   match.Asset
		linked  string
	}{
		"owner in the package": {"Widgets", owned, "exact"},
		"a common word":        {"Server", pkg("npm", "servers", "5.3.10"), ""},
		"a short name":         {"Vue", pkg("npm", "vuejs", "5.3.10"), ""},
		"scoped common word":   {"core.js", pkg("npm", "@babel/core", "5.3.10"), ""},
		"unrelated":            {"left-pad", pkg("npm", "next", "5.3.10"), ""},
	} {
		llm := linkLLM(s.product, yes(quoteNext))
		res := run(t, setup{llm: llm, assets: []match.Asset{s.asset}}, advisoryFor(s.product))
		got := ""
		if len(res.Match.Assets) == 1 {
			got = res.Match.Assets[0].LinkedBy
		}
		if llm.calls["link"] != 0 || len(res.Match.NameChecks) != 0 || got != s.linked {
			t.Errorf("%s: %d questions, checks %+v, linked by %q", name, llm.calls["link"], res.Match.NameChecks, got)
		}
	}
}

func TestSamePairIsAskedOnce(t *testing.T) {
	llm := linkLLM("Next.js", yes(quoteNext))
	p := setup{llm: llm, assets: []match.Asset{pkg("npm", "next", "5.3.10"), pkg("npm", "next", "4.0.0")}}.pipeline(t)
	for _, id := range []string{"CVE-2026-10003", "CVE-2026-10004"} {
		rec := advisoryFor("Next.js")
		rec.ID = id
		res, _, err := p.Run(context.Background(), rec)
		if err != nil || len(res.Match.Assets) != 2 || res.Match.Assets[1].LinkedBy != "model" {
			t.Fatalf("%s: %+v, %v", id, res.Match, err)
		}
	}
	if llm.calls["link"] != 1 {
		t.Errorf("%d questions for one pair", llm.calls["link"])
	}
	// Another advisory uses the same product name for other software and
	// never names our package: the earlier yes is not reused.
	llm = linkLLM("protobuf.js", yes(quoteNext))
	p = setup{llm: llm, assets: []match.Asset{pkg("npm", "protobufjs", "5.3.10")}}.pipeline(t)
	if res, _, err := p.Run(context.Background(), advisoryFor("protobuf.js")); err != nil || res.Match.Assets[0].LinkedBy != "model" {
		t.Fatalf("first advisory: %+v, %v", res.Match, err)
	}
	rec := advisoryFor("protobuf.js")
	rec.ID, rec.Description = "CVE-2026-10005", "A flaw in protobuf.js, the Rust crate, allows remote code execution. "+quoteAffected+". "+quoteFixed+"."
	llm.answers["link"] = []string{no}
	res, _, err := p.Run(context.Background(), rec)
	if err != nil || llm.calls["link"] != 2 || len(res.Match.Assets) != 0 {
		t.Errorf("same name, other software: %d questions, match %+v, %v", llm.calls["link"], res.Match, err)
	}
}

// A cached yes is reused only where its quote would pass the guards again:
// a later advisory that names the package only as a word is asked anew.
func TestCachedYesNeedsItsQuoteHere(t *testing.T) {
	llm := linkLLM("Next.js", yes(quoteNext))
	p := New(Deps{LLM: llm}, Options{})
	for _, text := range []string{
		advisoryFor("Next.js").Description,
		"A flaw in Next.js lets the next request read another user's session.",
	} {
		checks := []cve.NameCheck{{Product: "Next.js", Ecosystem: "npm", Package: "next"}}
		if err := p.SamePackages(context.Background(), checks, []Source{{Name: "advisory", Text: text}}); err != nil {
			t.Fatal(err)
		}
	}
	if llm.calls["link"] < 2 {
		t.Errorf("%d questions: the yes was reused where its quote is not in the text", llm.calls["link"])
	}
}

func TestOSVOutranksTheModel(t *testing.T) {
	next := pkg("npm", "next", "5.3.10")
	entry := func(name string) *osv.Index {
		return osv.NewIndex([]osv.Vuln{{Repo: "shop", Source: next.Source, Package: name, Version: "5.3.10", Ecosystem: "npm", Name: name,
			ID: "GHSA-aaaa-bbbb-cccc", CVEs: []string{"CVE-2026-10003"}, Fixed: "5.3.50"}})
	}
	// OSV confirms the package: linked without a question, whatever the model would say.
	llm := linkLLM("Next.js", no)
	res := run(t, setup{llm: llm, assets: []match.Asset{next}, vulns: entry("next")}, advisoryFor("Next.js"))
	if llm.calls["link"] != 0 || len(res.Match.Assets) != 1 || res.Match.Assets[0].LinkedBy != "osv" {
		t.Errorf("confirmed: %d questions, assets %+v", llm.calls["link"], res.Match.Assets)
	}
	// OSV ties the CVE to another npm package we scanned: the look-alike is not linked.
	llm = linkLLM("Next.js", yes(quoteNext))
	res = run(t, setup{llm: llm, assets: []match.Asset{next, pkg("npm", "nextjs-toolkit", "5.3.10")}, vulns: entry("nextjs-toolkit")}, advisoryFor("Next.js"))
	c := res.Match.NameChecks
	if llm.calls["link"] != 0 || len(c) != 1 || c[0].Verdict != "no" || c[0].By != "osv" || len(res.Match.Assets) != 1 || res.Match.Assets[0].Package != "nextjs-toolkit" {
		t.Errorf("named another: %d questions, checks %+v, assets %+v", llm.calls["link"], c, res.Match.Assets)
	}
	// An OSV entry in another ecosystem says nothing about this one.
	llm = linkLLM("Next.js", yes(quoteNext))
	res = run(t, setup{llm: llm, assets: []match.Asset{next}, vulns: osv.NewIndex([]osv.Vuln{{Repo: "x", Package: "next-py", Version: "1", Ecosystem: "PyPI", ID: "PYSEC-1", CVEs: []string{"CVE-2026-10003"}}})}, advisoryFor("Next.js"))
	if llm.calls["link"] != 1 || res.Match.Assets[0].LinkedBy != "model" {
		t.Errorf("other ecosystem: %d questions, assets %+v", llm.calls["link"], res.Match.Assets)
	}
}

// Names past the cap are dropped unasked, counted on the result, and do not
// send it to review; the ones within it all go in one call.
func TestNamesPastTheCapAreDropped(t *testing.T) {
	var assets []match.Asset
	var list []string
	for i := range maxNameChecks + 2 {
		assets = append(assets, pkg(fmt.Sprintf("eco%d", i), "next", "5.3.10"))
		list = append(list, answer(i+1, "no", quoteNo))
	}
	llm := linkLLM("Next.js", answers(list...))
	res := run(t, setup{llm: llm, assets: assets}, advisoryFor("Next.js"))
	if llm.calls["link"] != 1 || len(res.Match.NameChecks) != maxNameChecks || res.Match.NameChecksDropped != 2 || strings.Contains(res.ReviewReason, "possible match") {
		t.Fatalf("%d questions, %d checks, %d dropped, status %s (%s)", llm.calls["link"], len(res.Match.NameChecks), res.Match.NameChecksDropped, res.Status, res.ReviewReason)
	}
}

// Every name of a CVE goes in one call; only the unclear ones are asked
// again, together, in one recheck that keeps their ids.
func TestNamesAreAskedInOneCall(t *testing.T) {
	var assets []match.Asset
	for _, eco := range []string{"npm", "pypi", "go", "maven"} {
		a := pkg(eco, "next", "5.3.10")
		a.Name = eco + ":" + a.Name
		assets = append(assets, a)
	}
	llm := linkLLM("Next.js", "")
	llm.answers["link"] = []string{
		answers(answer(1, "yes", quoteNext), answer(2, "no", quoteNo), answer(3, "unclear", ""), answer(4, "unclear", "")),
		answers(answer(3, "no", quoteNo), answer(4, "unclear", "")),
	}
	res := run(t, setup{llm: llm, docs: advisory, assets: assets}, advisoryFor("Next.js"))
	if llm.calls["link"] != 2 || len(res.Match.NameChecks) != 4 {
		t.Fatalf("%d questions, checks %+v", llm.calls["link"], res.Match.NameChecks)
	}
	got := map[string]string{}
	for _, c := range res.Match.NameChecks {
		got[c.Ecosystem] = c.Verdict + ": " + c.Note
	}
	want := map[string]string{"npm": "yes: ", "pypi": "no: ",
		"go":    "no: first answer: the model said unclear; recheck: no",
		"maven": "unclear: first answer: the model said unclear; recheck: the model said unclear"}
	for eco, w := range want {
		if got[eco] != w {
			t.Errorf("%s: %q, want %q", eco, got[eco], w)
		}
	}
	if len(res.Match.Assets) != 1 || res.Match.Assets[0].LinkedBy != "model" || res.Status != cve.StatusReview {
		t.Errorf("assets %+v, status %s, checks %+v", res.Match.Assets, res.Status, res.Match.NameChecks)
	}
	// The recheck lists only the two unclear names, under their first ids.
	var recheck string
	for _, u := range llm.users {
		if strings.Contains(u, "<<<SOURCE your previous answer>>>") {
			recheck = u
		}
	}
	if !strings.HasPrefix(recheck, `FACTS {"packages":[{"id":3,"advisory_product":"Next.js","ecosystem":"go","package":"next"},{"id":4,`) || strings.Contains(recheck, `"id":1,"advisory`) {
		t.Errorf("recheck prompt: %q", recheck[:min(len(recheck), 300)])
	}
}

// The rules settle what the facts already settle, before any model call.
func TestRulesBeforeTheModel(t *testing.T) {
	// A scan ties the CVE to a PyPI package we run: the npm look-alike is
	// not the advisory's software.
	pyNext := pkg("pypi", "next", "2.0.0")
	pyNext.Name, pyNext.Source = "shop/api/requirements.txt:next@2.0.0", "api/requirements.txt"
	vulns := osv.NewIndex([]osv.Vuln{{Repo: "shop", Source: pyNext.Source, Package: "next", Version: "2.0.0", Ecosystem: "PyPI", Name: "next",
		ID: "PYSEC-2026-1", CVEs: []string{"CVE-2026-10003"}, Fixed: "2.0.1"}})
	llm := linkLLM("Next.js", yes(quoteNext))
	res := run(t, setup{llm: llm, assets: []match.Asset{pkg("npm", "next", "5.3.10"), pyNext}, vulns: vulns}, advisoryFor("Next.js"))
	c := res.Match.NameChecks
	if llm.calls["link"] != 0 || len(c) != 1 || c[0].Ecosystem != "npm" || c[0].Verdict != "no" || c[0].By != "rule" {
		t.Errorf("other ecosystem: %d questions, checks %+v", llm.calls["link"], c)
	}
	if len(res.Match.Assets) != 1 || res.Match.Assets[0].Ecosystem != "pypi" {
		t.Errorf("other ecosystem: assets %+v", res.Match.Assets)
	}
	// The KEV keep is for a model "no" only: a rule "no" drops an exact name too.
	res = run(t, setup{llm: linkLLM("Next", no), kev: fakeKEV{listed: true}, assets: []match.Asset{pkg("npm", "next", "5.3.10"), pyNext}, vulns: vulns}, advisoryFor("Next"))
	if c := res.Match.NameChecks; len(c) != 1 || c[0].By != "rule" || len(res.Match.Assets) != 1 || res.Match.Assets[0].Ecosystem != "pypi" {
		t.Errorf("other ecosystem on KEV: checks %+v, assets %+v", c, res.Match.Assets)
	}
	// Two spellings of the product reach one package: one question, under
	// the extracted name.
	rec := advisoryFor("Next.js")
	rec.Affected[0].Product = "NextJS"
	llm = linkLLM("Next.js", yes(quoteNext))
	res = run(t, setup{llm: llm, docs: advisory, assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, rec)
	if c := res.Match.NameChecks; llm.calls["link"] != 1 || len(c) != 1 || c[0].Product != "Next.js" || c[0].Verdict != "yes" {
		t.Errorf("two spellings: %d questions, checks %+v", llm.calls["link"], c)
	}
}

// The fix lookup follows the link: the diff is for the package the model
// tied to the advisory, under the name the manifest uses.
func TestFixForAModelLinkedPackage(t *testing.T) {
	res := run(t, setup{llm: linkLLM("Next.js", yes(quoteNext)), assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor("Next.js"))
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "web"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "web", "package.json"), []byte("{\n  \"dependencies\": {\n    \"next\": \"5.3.10\"\n  }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := fix.Fixer{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	got := f.For(context.Background(), res)
	if got == nil || got.File != "web/package.json" || got.Package != "next" || !strings.Contains(got.Diff, `+    "next": "5.3.50"`) {
		t.Fatalf("fix: %+v", got)
	}
	// Rejected: no asset, so no diff.
	res = run(t, setup{llm: linkLLM("Next.js", no), assets: []match.Asset{pkg("npm", "next", "5.3.10")}}, advisoryFor("Next.js"))
	if got := f.For(context.Background(), res); got != nil {
		t.Errorf("fix for a rejected name: %+v", got)
	}
}

// A "no" takes an exact-name match out, so its quote passes the same check as
// a "yes": a word or a few letters any page holds is not a quote of it. The
// same check guards the breaking-change quotes.
func TestShortOrPartialQuoteDoesNotBackAnAnswer(t *testing.T) {
	sources := []Source{{Name: "advisory", Text: "The flaw allows remote attackers to run code in the Acme Java client, not the npm package."}}
	for quote, want := range map[string]string{
		"e":                               "unclear",
		"the":                             "unclear",
		"allows":                          "unclear",
		"he flaw allows remote attackers": "unclear", // starts inside a word
		"the Acme Java client, not the npm package": "no",
	} {
		if got, _, note := judgeLink(linkAnswer{ID: 1, SamePackage: "no", Quote: quote}, "npm", "acme", sources); got != want {
			t.Errorf("no with quote %q: %s (%s), want %s", quote, got, note, want)
		}
	}
	for quote, want := range map[string]bool{"allows": false, "he flaw allows remote attackers": false, "allows remote attackers to run code": true} {
		if got := quoteIn(quote, sources, "acme"); got != want {
			t.Errorf("quoteIn(%q) = %v, want %v", quote, got, want)
		}
	}
}

// minQuoteWords is the number every prompt states in quoteLength, and every
// prompt that asks for a quote states it.
func TestQuoteLengthMatchesThePrompts(t *testing.T) {
	if !strings.Contains(quoteLength, " "+[]string{"zero", "one", "two", "three", "four", "five", "six"}[minQuoteWords]+" ") {
		t.Errorf("quoteLength %q does not state minQuoteWords %d", quoteLength, minQuoteWords)
	}
	for name, prompt := range map[string]string{"extract": extractRules, "link": linkSystem, "breaking": breakingSystem, "bounds": boundsSystem, "precondition": preconditionSystem} {
		if !strings.Contains(prompt, quoteLength) {
			t.Errorf("the %s prompt does not state %q", name, quoteLength)
		}
	}
}
