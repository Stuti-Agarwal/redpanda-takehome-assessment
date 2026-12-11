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
	text := "The npm package next is affected by this flaw. Some say requests is affected by it too."
	pairs := []namePair{
		{Product: "Next.js", Ecosystem: "npm", Package: "next", Expect: "yes", Text: text},
		{Product: "request", Ecosystem: "pypi", Package: "requests", Expect: "no", Text: text},
		{Product: "color", Ecosystem: "npm", Package: "colors", Expect: "no", Text: text},
		{Product: "Jinja", Ecosystem: "pypi", Package: "jinja2", Expect: "yes", Text: text},
	}
	llm := answers{
		`{"same_package":"yes","quote":"The npm package next is affected"}`,        // right
		`{"same_package":"yes","quote":"Some say requests is affected by it too"}`, // a wrong yes
		`{"same_package":"no","quote":""}`,                                         // right
		`{"same_package":"yes","quote":"not in the text at all"}`,                  // counts as unclear: wrong, but not a wrong yes
	}
	var out strings.Builder
	right, wrongYes := scorePairs(context.Background(), triage.New(triage.Deps{LLM: &llm}, triage.Options{}), pairs, &out)
	if right != 2 || wrongYes != 1 {
		t.Errorf("right %d, wrong yes %d\n%s", right, wrongYes, out.String())
	}
}
