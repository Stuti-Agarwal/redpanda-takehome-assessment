package triage

import (
	"strings"
	"testing"
)

// The page text is in the shape fetch gives a GitHub releases page: one line,
// each release after "<who> released this <date>", its tag first.
func TestReleases(t *testing.T) {
	page := "Releases · aio-libs/aiohttp 3.14.5 Latest Compare " +
		"github-actions released this 11 Oct 00:56 v3.14.5 This tag was signed. Bug fixes. " +
		"bdraco released this 03 Jan 17:27 · 5064 commits to master since this release 3.13.3 Fixed CVE-2025-69223. " +
		"someone released this with no tag"
	got := releases(page)
	if len(got) != 2 || got[0].version != "3.14.5" || got[1].version != "3.13.3" || got[1].notes != " Fixed CVE-2025-69223. someone" {
		t.Errorf("got %+v", got)
	}
}

// The guards on a "fixed" answer, without a page fetch.
func TestJudgeNotes(t *testing.T) {
	named := []release{{"3.13.3", " Security fixes Fixed CVE-2025-69223 in the request parser. "}, {"3.12.16", " Backported the fix for CVE-2025-69223. "}}
	for name, c := range map[string]struct {
		ans      notesAnswer
		fix, why string
	}{
		"fixed, tag with v":          {notesAnswer{"fixed", "v3.13.3", "Fixed CVE-2025-69223 in the request parser"}, "3.13.3", ""},
		"not a release on the page":  {notesAnswer{"fixed", "3.13.4", "Fixed CVE-2025-69223 in the request parser"}, "", "not a release on the page"},
		"quote from another release": {notesAnswer{"fixed", "3.12.16", "Fixed CVE-2025-69223 in the request parser"}, "", "quote is not in that release"},
		"quote without the CVE":      {notesAnswer{"fixed", "3.13.3", "Security fixes Fixed"}, "", "does not name"},
		"not fixed":                  {notesAnswer{"not_fixed", "", ""}, "", "no release fixes it"},
		"no answer":                  {notesAnswer{}, "", "could not tell"},
	} {
		r := judgeNotes(c.ans, "CVE-2025-69223", named)
		if r.fix != c.fix || !strings.Contains(r.why, c.why) || (c.why == "") != (r.why == "") {
			t.Errorf("%s: got %+v, want fix %q, why containing %q", name, r, c.fix, c.why)
		}
	}
}
