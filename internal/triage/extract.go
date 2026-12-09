// extract: schema-constrained model call, then parse and validate.
// The repair loop re-asks at most MaxRepairs times with the validation errors appended (repairMessage).
// Still without a product after that is reported as failed; that is a content outcome, not an error.

package triage

import (
	"context"
	"fmt"
	"strings"

	"cvetriage/internal/cve"
)

// extraction is the outcome of the extract step.
type extraction struct {
	ext      cve.Extraction
	coverage float64
	ok       bool // false: no usable extraction after every repair
}

// extract reads the affected product, versions, preconditions and fix out of
// the sources. When the answer is not valid JSON or fails validation it is
// sent back with the reasons, at most MaxRepairs times. The best validated
// answer seen is kept: a later attempt can be worse than an earlier one.
//
// The error is only ever a failed model call.
func (p *Pipeline) extract(ctx context.Context, llm LLM, rec cve.Record, sources []source, verify bool) (extraction, error) {
	system, user, schema := extractPrompt(rec, sources, verify)
	texts := make([]string, len(sources))
	for i, s := range sources {
		texts[i] = s.text
	}

	var best extraction
	prompt := user
	for attempt := 0; attempt <= p.o.MaxRepairs; attempt++ {
		step := "extract"
		if attempt > 0 {
			step = "repair"
		}
		raw, err := p.call(ctx, llm, step, system, prompt, schema)
		if err != nil {
			return extraction{}, err
		}
		var problems []string
		parsed, err := ParseJSON[cve.Extraction](raw)
		if err != nil {
			p.observe(Call{Step: step, Outcome: OutcomeInvalidJSON})
			problems = []string{err.Error()}
		} else {
			clean, coverage, errs := ValidateExtraction(parsed, texts)
			if clean.Product != "" && (!best.ok || coverage > best.coverage) {
				best = extraction{ext: clean, coverage: coverage, ok: true}
			}
			if len(errs) == 0 {
				return best, nil
			}
			p.observe(Call{Step: step, Outcome: OutcomeInvalidFields})
			for _, e := range errs {
				problems = append(problems, e.Error())
			}
		}
		prompt = user + "\n\n" + repairMessage(raw, problems)
	}
	return best, nil
}

// repairMessage tells the model what was wrong with its last answer. The
// answer itself is included so it can correct rather than start again, cut
// to a bounded length.
func repairMessage(previous string, problems []string) string {
	return fmt.Sprintf("Your previous answer was:\n%s\n\nIt failed these checks:\n- %s\n\n"+
		"Return the corrected JSON object only. Remove anything you cannot support with an exact quote from the sources.",
		truncate(previous, 2000), strings.Join(problems, "\n- "))
}
