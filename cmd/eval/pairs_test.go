package main

import (
	"context"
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
		`{"answers":[{"id":1,"same_package":"no","quote":""}]}`,                                                     // right
		`{"answers":[{"id":1,"same_package":"yes","quote":"not in the text at all"}]}`,                              // counts as unclear: wrong, but not a wrong yes
		`{"answers":[{"id":1,"same_package":"unclear","quote":""}]}`,                                                // the recheck stays unclear
		`{"answers":[{"id":1,"same_package":"yes","quote":"It hits untrusted YAML files"}]}`,                        // yaml only as a word: rejected
		`{"answers":[{"id":1,"same_package":"no","quote":""}]}`,                                                     // the recheck says no: still review, and right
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
