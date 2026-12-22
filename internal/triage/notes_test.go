package triage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/osv"
)

// The page text is in the shape fetch gives a GitHub releases page: one line,
// each release after "<who> released this <date>", its tag first.
func TestReleases(t *testing.T) {
	page := "Releases · aio-libs/aiohttp 3.14.5 Latest Compare " +
		"github-actions released this 11 Oct 00:56 v3.14.5 This tag was signed. Bug fixes. " +
		"bdraco released this 03 Jan 17:27 · 5064 commits to master since this release 3.13.3 Fixed CVE-2025-69223. " +
		"keycloak released this 27 Sep 02:22 nightly 94ec569 Validate 26.8.2 imports. " +
		"runc released this 12 Nov 09:30 Immutable release. Only release title and notes can be modified. v1.6.0-rc.2 Fixes CVE-2026-119101. " +
		"nginx released this 14 Oct 08:28 release-1.31.9 Fixes. " +
		"pgbouncer released this 14 Oct 08:28 pgbouncer_1_26_1 Fixes. " +
		"someone released this with no tag"
	var got []string
	for _, r := range releases(page) {
		got = append(got, r.version+":"+r.notes)
	}
	want := []string{"3.14.5: This tag was signed. Bug fixes. bdraco", "3.13.3: Fixed CVE-2025-69223. keycloak",
		"1.6.0-rc.2: Fixes CVE-2026-119101. nginx", "1.31.9: Fixes. pgbouncer", "1.26.1: Fixes. someone"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// The guards on a "fixed" answer, without a page fetch.
func TestJudgeNotes(t *testing.T) {
	named := []release{{"3.13.3", " Security fixes Fixed CVE-2025-69223 in the request parser. "}, {"3.12.16", " Backported the fix for CVE-2025-69223. "}}
	const main, backport = "Fixed CVE-2025-69223 in the request parser", "Backported the fix for CVE-2025-69223"
	fixed := func(fs ...notesFix) notesAnswer { return notesAnswer{Verdict: "fixed", Fixes: fs} }
	for name, c := range map[string]struct {
		ans   notesAnswer
		fixes string // joined with ","
		why   string
	}{
		"fixed, tag with a prefix":            {fixed(notesFix{"release-3.13.3", main, ""}), "3.13.3", ""},
		"fixed on two lines":                  {fixed(notesFix{"3.13.3", main, ""}, notesFix{"v3.12.16", backport, ""}), "3.13.3,3.12.16", ""},
		"quote starts with the version shown": {fixed(notesFix{"3.13.3", "3.13.3 Security fixes Fixed CVE-2025-69223", ""}), "3.13.3", ""},
		"not a release on the page":           {fixed(notesFix{"3.13.4", main, ""}), "", "not a release on the page"},
		"quote from another release":          {fixed(notesFix{"3.12.16", main, ""}), "", "quote is not in that release"},
		"quote without the CVE":               {fixed(notesFix{"3.13.3", "Security fixes Fixed", ""}), "", "does not name"},
		"quote that is only the CVE":          {fixed(notesFix{"3.13.3", "CVE-2025-69223", ""}), "", "does not name"},
		"one bad entry sends all to review":   {fixed(notesFix{"3.13.3", main, ""}, notesFix{"3.12.16", main, ""}), "", "quote is not in that release"},
		"fixed but no release listed":         {fixed(), "", "could not tell"},
		"not fixed":                           {notesAnswer{Verdict: "not_fixed"}, "", "no release fixes it"},
		"no answer":                           {notesAnswer{}, "", "could not tell"},
	} {
		r := judgeNotes(c.ans, "CVE-2025-69223", named)
		if strings.Join(r.Fixes, ",") != c.fixes || !strings.Contains(r.Why, c.why) || (c.why == "") != (r.Why == "") {
			t.Errorf("%s: got %+v, want fixes %q, why containing %q", name, r, c.fixes, c.why)
		}
	}
}

// The second reading of each quoted line, with a fake model. The two keycloak
// lines name the CVE and pass the quote check; only the line check stops them.
func TestFixLineCheck(t *testing.T) {
	const repo = "https://github.com/keycloak/keycloak"
	const incomplete = "[CVE-2026-110931 ] Unauthenticated JVM termination via SAML 1.1 AuthorityBinding parser loop, incomplete fix of CVE-2026-7307"
	const bypass = "[CVE-2026-97848 ] Protocol mapper with jsonType=JSON bypasses CVE-2026-16102 fix"
	const fixes = "[CVE-2026-96460 ] Token from token exchange can have unlimited expiration"
	page := releasesPage("Releases github-actions released this 02 Oct 10:12 26.8.2 Security fixes " + incomplete + " #54693 " + bypass + " #54701 " + fixes + " #54700 ")
	answer := func(quote string) string { return notesJSON("fixed", quote, "26.8.2") }
	withHeading := func(h string) string {
		b, _ := json.Marshal(notesAnswer{Verdict: "fixed", Fixes: []notesFix{{"26.8.2", fixes, h}}})
		return string(b)
	}
	for name, c := range map[string]struct {
		cve, notes, line string
		err              error // the line check call's
		fixes, why       string
		sent             string // in the line check's prompt; "" for none
	}{
		"yes":                                  {"CVE-2026-96460", answer(fixes), `{"fixes_itself":"yes"}`, nil, "26.8.2", "", ""},
		"the heading goes with the line":       {"CVE-2026-96460", withHeading("Security fixes"), `{"fixes_itself":"yes"}`, nil, "26.8.2", "", "<<<SOURCE section of release 26.8.2 up to the line>>>\nsecurity fixes [cve-2026-110931 ]"},
		"a heading not on the page is dropped": {"CVE-2026-96460", withHeading("Bug fixes"), `{"fixes_itself":"yes"}`, nil, "26.8.2", "", ""},
		"a release listed twice, checked once": {"CVE-2026-96460", notesJSON("fixed", fixes, "26.8.2", "v26.8.2"), `{"fixes_itself":"yes"}`, nil, "26.8.2", "", ""},
		"the line check call fails":            {"CVE-2026-96460", answer(fixes), "", errors.New("timeout"), "", "line check failed", ""},
		"no: incomplete fix of CVE-2026-7307":  {"CVE-2026-7307", answer(incomplete), `{"fixes_itself":"no"}`, nil, "", "second reading", ""},
		"no: bypasses CVE-2026-16102 fix":      {"CVE-2026-16102", answer(bypass), `{"fixes_itself":"no"}`, nil, "", "second reading", ""},
		"bad JSON":                             {"CVE-2026-96460", answer(fixes), `yes`, nil, "", "second reading", ""},
	} {
		llm := &fakeLLM{answers: map[string][]string{"notes": {c.notes}, "fixline": {c.line}}, errs: map[string]error{"fixline": c.err}}
		p := New(Deps{LLM: llm, Fetcher: page, Vulns: osv.NewIndex([]osv.Vuln{{Repo: "r", Source: "s", Package: "keycloak", CVEs: []string{c.cve}, Repository: repo}})},
			Options{ReleaseNotes: true})
		got, why, err := p.FixFromNotes(context.Background(), c.cve, cve.AssetHit{Package: "keycloak", Ecosystem: "maven", Repo: "r", Source: "s"})
		if (err != nil) != (c.err != nil) || strings.Join(got, ",") != c.fixes || !strings.Contains(why, c.why) || (c.why == "") != (why == "") || llm.calls["fixline"] != 1 {
			t.Errorf("%s: got %q, %q after %d line checks; want %q, %q", name, got, why, llm.calls["fixline"], c.fixes, c.why)
		}
		prompt := llm.users[len(llm.users)-1]
		if headed := strings.Contains(prompt, "section of release"); headed != (c.sent != "") || !strings.Contains(prompt, c.sent) {
			t.Errorf("%s: line check prompt %q, want it to hold %q", name, prompt, c.sent)
		}
	}
}

func TestSection(t *testing.T) {
	const text = "26.8.2 Security fixes [CVE-1 ] Bad cookie #1 Known issues [CVE-2 ] Token expiry #2 Bug fixes #3 crash"
	const quote = "[CVE-2 ] Token expiry"
	for h, want := range map[string]string{
		"Security fixes":  "security fixes [cve-1 ] bad cookie #1 known issues", // the later heading goes too
		"known  ISSUES":   "known issues",                                       // the same once normalised
		"Bug fixes":       "",                                                   // after the line
		"Release summary": "",                                                   // not on the page
		"":                "",
	} {
		if got := section(text, notesFix{"26.8.2", quote, h}); got != want {
			t.Errorf("heading %q: got %q, want %q", h, got, want)
		}
	}
}

// An answer with no fix is not kept: the page may be read before the fixing
// release is published, and a model answer may not parse. The next call
// reads the page and asks again.
func TestNoFixIsNotCached(t *testing.T) {
	const id, line = "CVE-2026-96460", "[CVE-2026-96460 ] Token from token exchange can have unlimited expiration"
	before := releasesPage("Releases github-actions released this 01 Oct 10:12 26.8.1 Bug fixes #1 ")
	after := releasesPage("Releases github-actions released this 02 Oct 10:12 26.8.2 Security fixes " + line + " #2 ")
	for name, c := range map[string]struct {
		first releasesPage
		notes []string
	}{
		"page read before the release": {before, []string{notesJSON("fixed", line, "26.8.2")}},
		"answer that did not parse":    {after, []string{"not JSON", notesJSON("fixed", line, "26.8.2")}},
	} {
		page := c.first
		llm := &fakeLLM{answers: map[string][]string{"notes": c.notes, "fixline": {`{"fixes_itself":"yes"}`}}}
		p := New(Deps{LLM: llm, Fetcher: &page, Vulns: osv.NewIndex([]osv.Vuln{{Repo: "r", Source: "s", Package: "keycloak", CVEs: []string{id}, Repository: "https://github.com/keycloak/keycloak"}})},
			Options{ReleaseNotes: true})
		hit := cve.AssetHit{Package: "keycloak", Ecosystem: "maven", Repo: "r", Source: "s"}
		if got, why, err := p.FixFromNotes(context.Background(), id, hit); err != nil || len(got) != 0 || why == "" {
			t.Fatalf("%s, first read: %q, %q, %v", name, got, why, err)
		}
		page = after
		if got, why, err := p.FixFromNotes(context.Background(), id, hit); err != nil || strings.Join(got, ",") != "26.8.2" {
			t.Errorf("%s, second read: %q, %q, %v; want the fix in 26.8.2", name, got, why, err)
		}
	}
}

// A no-fix answer is kept for the release text it was given: the same
// releases do not ask again, a new release that names the CVE does.
func TestNoFixIsCachedPerReleaseText(t *testing.T) {
	const id, line = "CVE-2026-96460", "[CVE-2026-96460 ] Token from token exchange can have unlimited expiration"
	page := releasesPage("Releases github-actions released this 01 Oct 10:12 26.8.1 Known issues " + line + " #1 ")
	llm := &fakeLLM{answers: map[string][]string{"notes": {`{"verdict":"not_fixed","fixes":[]}`, notesJSON("fixed", line, "26.8.2")}, "fixline": {`{"fixes_itself":"yes"}`}}}
	p := New(Deps{LLM: llm, Fetcher: &page, Vulns: osv.NewIndex([]osv.Vuln{{Repo: "r", Source: "s", Package: "keycloak", CVEs: []string{id}, Repository: "https://github.com/keycloak/keycloak"}})},
		Options{ReleaseNotes: true})
	hit := cve.AssetHit{Package: "keycloak", Ecosystem: "maven", Repo: "r", Source: "s"}
	for range 2 {
		if got, _, err := p.FixFromNotes(context.Background(), id, hit); err != nil || len(got) != 0 {
			t.Fatalf("same releases: %q, %v", got, err)
		}
	}
	if llm.calls["notes"] != 1 {
		t.Errorf("same releases asked %d times, want 1", llm.calls["notes"])
	}
	page = releasesPage("Releases github-actions released this 02 Oct 10:12 26.8.2 Security fixes " + line + " #2 " + string(page))
	if got, why, err := p.FixFromNotes(context.Background(), id, hit); err != nil || strings.Join(got, ",") != "26.8.2" {
		t.Errorf("new release: %q, %q, %v; want the fix in 26.8.2", got, why, err)
	}
}
