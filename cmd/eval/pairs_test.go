// Tests for the scoring in `eval pairs`, `eval breaking` and `eval notes` with scripted model answers, and that every notes row matches its recorded page.

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"cvetriage/internal/triage"
)

type answers []string

func (a *answers) Complete(context.Context, string, string, []byte) (string, error) {
	next := (*a)[0]
	*a = (*a)[1:]
	return next, nil
}

func TestScorePairs(t *testing.T) {
	text := "The npm package next is affected by this flaw. Some say the requests package is affected by it too. It hits untrusted YAML files. Fixed in pkg:pypi/pyyaml 5.4."
	pairs := []namePair{
		{Product: "Next.js", Ecosystem: "npm", Package: "next", Expect: "yes", Text: text},
		{Product: "request", Ecosystem: "pypi", Package: "requests", Expect: "no", Text: text},
		{Product: "color", Ecosystem: "npm", Package: "colors", Expect: "no", Text: text},
		{Product: "Jinja", Ecosystem: "pypi", Package: "jinja2", Expect: "yes", Text: text},
		{Product: "PyYAML", Ecosystem: "pypi", Package: "yaml", Expect: "unclear", Text: text},
		{Product: "PyYAML", Ecosystem: "pypi", Package: "PyYAML", Expect: "yes", Text: text},
	}
	llm := answers{
		`{"answers":[{"id":1,"same_package":"yes","quote":"The npm package next is affected"}]}`,                    // right
		`{"answers":[{"id":1,"same_package":"yes","quote":"Some say the requests package is affected by it too"}]}`, // a wrong yes
		`{"answers":[{"id":1,"same_package":"no","quote":"The npm package next is affected"}]}`,                     // right
		`{"answers":[{"id":1,"same_package":"yes","quote":"not in the text at all"}]}`,                              // counts as unclear: wrong, but not a wrong yes
		`{"answers":[{"id":1,"same_package":"unclear","quote":""}]}`,                                                // the recheck stays unclear
		`{"answers":[{"id":1,"same_package":"yes","quote":"It hits untrusted YAML files"}]}`,                        // yaml only as a word: rejected
		`{"answers":[{"id":1,"same_package":"no","quote":"It hits untrusted YAML files"}]}`,                         // the recheck says no: still review, and right
		`{"answers":[{"id":1,"same_package":"yes","quote":"It hits untrusted YAML files"}]}`,                        // yaml, the PyYAML module, only as a word: rejected
		`{"answers":[{"id":1,"same_package":"yes","quote":"Fixed in pkg:pypi/pyyaml 5.4"}]}`,                        // a clean recheck yes: linked on recheck, right
	}
	var out strings.Builder
	right, wrongYes, rejected, onRecheck := scorePairs(context.Background(), triage.New(triage.Deps{LLM: &llm}, triage.Options{}), pairs, &out)
	if right != 4 || wrongYes != 1 || rejected != 1 || onRecheck != 1 {
		t.Errorf("right %d, wrong yes %d, rejected first yes %d, linked on recheck %d\n%s", right, wrongYes, rejected, onRecheck, out.String())
	}
}

func TestScoreBreaking(t *testing.T) {
	notes := "This release removes the old client. Users must move to the new one."
	rows := []breakingRow{
		{Ecosystem: "npm", Package: "a", From: "1.0.0", To: "2.0.0", Expect: "yes"},                                                        // rules: right
		{Ecosystem: "npm", Package: "b", From: "1.0.0", To: "1.0.1", Expect: "likely", Repository: "https://github.com/x/b", Notes: notes}, // model says no: a wrong no
		{Ecosystem: "npm", Package: "c", From: "0.1.0", To: "0.2.0", Expect: "yes", Repository: "https://github.com/x/c", Notes: notes},    // model says yes with a real quote: right
		{Ecosystem: "npm", Package: "d", From: "0.1.0", To: "0.2.0", Expect: "no", Repository: "https://github.com/x/d", Notes: notes},     // fabricated quote: stays likely, wrong
	}
	llm := answers{
		`{"breaking":"no","quotes":["Users must move to the new one"],"must_change":""}`,
		`{"breaking":"yes","quotes":["This release removes the old client"],"must_change":"Use the new client."}`,
		`{"breaking":"no","quotes":["nothing changes for users here"],"must_change":""}`,
	}
	var out strings.Builder
	right, wrongNo := scoreBreaking(context.Background(), &llm, rows, &out)
	if right != 2 || wrongNo != 1 {
		t.Errorf("right %d, wrong no %d\n%s", right, wrongNo, out.String())
	}
	// With no model only the version rules speak.
	out.Reset()
	if right, _ := scoreBreaking(context.Background(), nil, rows, &out); right != 1 || !strings.Contains(out.String(), "switched off") {
		t.Errorf("rules alone: right %d\n%s", right, out.String())
	}
}

func TestScoreNotes(t *testing.T) {
	const repo = "https://github.com/x/y"
	pages := map[string]notesPage{repo: {Text: "x released this 02 Oct 10:12 v1.2.3 Security: fixed CVE-2026-1 in the parser. " +
		"x released this 01 Oct 10:12 v1.2.2 Same class of bug as CVE-2026-2. " +
		"x released this 01 Oct 10:11 v1.1.9 Backported the fix for CVE-2026-1."}}
	both := []string{"1.2.3", "1.1.9"}
	rows := []notesRow{
		{CVE: "CVE-2026-1", Repository: repo, Expect: both}, // both lines: right
		{CVE: "CVE-2026-1", Repository: repo, Expect: both}, // the backport left out: missed
		{CVE: "CVE-2026-1", Repository: repo, Expect: both}, // unclear: sent to review
		{CVE: "CVE-2026-2", Repository: repo},               // a release that does not fix it, passed by the line check: wrong
		{CVE: "CVE-2026-2", Repository: repo},               // the same, stopped by the line check: right
		{CVE: "CVE-2026-3", Repository: repo},               // not on the page: no call, right
	}
	const yes, no = `{"fixes_itself":"yes"}`, `{"fixes_itself":"no"}`
	const fix, backport = `{"release":"v1.2.3","quote":"Security: fixed CVE-2026-1 in the parser"}`, `{"release":"1.1.9","quote":"Backported the fix for CVE-2026-1"}`
	const mention = `{"verdict":"fixed","fixes":[{"release":"1.2.2","quote":"Same class of bug as CVE-2026-2"}]}`
	llm := answers{
		`{"verdict":"fixed","fixes":[` + fix + `,` + backport + `]}`, yes, yes,
		`{"verdict":"fixed","fixes":[` + fix + `]}`, yes,
		`{"verdict":"unclear","fixes":[]}`,
		mention, yes,
		mention, no,
	}
	var out strings.Builder
	right, wrong, missed, review := scoreNotes(context.Background(), &llm, pages, rows, &out)
	if right != 3 || wrong != 1 || missed != 1 || review != 1 || len(llm) != 0 {
		t.Errorf("right %d, wrong %d, missed %d, review %d, %d answers left\n%s", right, wrong, missed, review, len(llm), out.String())
	}
}

// Every row of the notes eval set names a CVE its page names, and expects a
// set of releases the page holds.
func TestNotesRowsMatchTheirPages(t *testing.T) {
	b, err := os.ReadFile("../../eval/notes_rows.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Pages map[string]notesPage `json:"pages"`
		Rows  []notesRow           `json:"rows"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	for _, r := range file.Rows {
		p, ok := file.Pages[r.Repository]
		if !ok || p.URL != r.Repository+"/releases" || p.Fetched == "" || !strings.Contains(p.Text, r.CVE) {
			t.Errorf("%s %s: no page naming it", r.Repository, r.CVE)
		}
		for _, e := range r.Expect {
			if !strings.Contains(p.Text, e) {
				t.Errorf("%s %s: expect %q not on the page", r.Repository, r.CVE, e)
			}
		}
		if r.Why == "" {
			t.Errorf("%s %s: no reason", r.Repository, r.CVE)
		}
	}
}
