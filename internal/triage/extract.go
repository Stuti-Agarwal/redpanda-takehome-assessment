// extract: schema-constrained model call, then parse and validate.
// The repair loop re-asks at most MaxRepairs times with the validation errors appended (repairMessage).
// Still without a product after that is reported as failed; that is a content outcome, not an error.

package triage

import (
	"context"
	"strings"

	"cvetriage/internal/cve"
)

// extraction is the outcome of the extract step.
type extraction struct {
	ext             cve.Extraction
	claimed, backed int      // quote counts from ValidateExtraction
	dropped         []string // values dropped one by one, as field[index]
	ok              bool     // false: no usable extraction after every repair
}

// extract reads the affected product, versions, preconditions and fix out of
// the sources. When the answer is not valid JSON or fails validation it is
// sent back with the reasons, at most MaxRepairs times. The best validated
// answer seen is kept, the one with the most fields backed and then the
// fewest cleared: a later attempt can be worse than an earlier one. A
// cleared field is already gone from the kept answer, so what it backs is
// what it is worth.
//
// The error is only ever a failed model call.
func (p *Pipeline) extract(ctx context.Context, llm LLM, rec cve.Record, sources []Source, verify bool) (extraction, error) {
	system, user, schema := extractPrompt(rec, sources, verify)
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
			clean, claimed, backed, errs := ValidateExtraction(parsed, sources)
			cleared, bestCleared := claimed-backed, best.claimed-best.backed
			if clean.Product != "" && (!best.ok || backed > best.backed || backed == best.backed && cleared < bestCleared) {
				best = extraction{ext: clean, claimed: claimed, backed: backed, dropped: dropped(errs), ok: true}
			}
			if len(errs) == 0 {
				return best, nil
			}
			for _, e := range errs {
				problems = append(problems, e.Error())
			}
			p.observe(Call{Step: step, Outcome: OutcomeInvalidFields, Problems: problems})
		}
		prompt = user + "\n\n" + repairMessage(raw, problems)
	}
	return best, nil
}

// maxRepairEcho caps the previous answer echoed in a repair prompt, in
// runes. Inherited value: both repair messages used 2000 before they were
// merged; no run measured it.
const maxRepairEcho = 2000

// repairMessage sends a rejected answer back with the reasons, so the model
// can correct rather than start again. The answer was written by a model
// that had just read untrusted text and may quote it, so it is wrapped as
// data like any other source. Used by the extraction repair, the name
// recheck and the single-call repair.
func repairMessage(previous string, problems []string) string {
	return wrapUntrusted("your previous answer", truncate(previous, maxRepairEcho)) +
		"\n\nThat answer failed these checks:\n- " + strings.Join(problems, "\n- ") +
		"\n\nReturn the corrected JSON object only. Remove anything you cannot support with an exact quote from the sources."
}
