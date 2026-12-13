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
	for name, c := range map[string]struct {
		ans      notesAnswer
		fix, why string
	}{
		"fixed, tag with a prefix":   {notesAnswer{"fixed", "release-3.13.3", "Fixed CVE-2025-69223 in the request parser"}, "3.13.3", ""},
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
