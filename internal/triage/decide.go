// Bounds: the hard rules as the most and least urgent priority allowed (KEV + in inventory is P1; not in inventory is P4; precondition not met is at most P3; code not reachable lowers the ceiling one level).
// decide: the model proposes a priority and rationale, which is clamped to the bounds.
// FallbackPriority decides from rules alone when the model call fails; the result records decided_by.

package triage

import (
	"context"
	"strings"

	"cvetriage/internal/cve"
)

// Facts are the checked inputs to a decision. None of them comes from the
// model unverified.
type Facts struct {
	KEV          bool
	InInventory  bool
	Affected     cve.Tri // is a version we run in an affected range?
	Precondition cve.Tri // do the advisory's preconditions hold for us?
	// Reachable is a code scan's answer to "does our code call the
	// vulnerable function?". Empty when no scan covered the CVE.
	Reachable cve.Tri
	EPSS      float64
	CVSS      float64
}

// maxRationale bounds model-written text that is stored and shown on the page.
const maxRationale = 500

// Bounds returns the most urgent and least urgent priority the rules allow.
// The model chooses inside this range and can never move outside it,
// whatever it reads in an advisory.
func Bounds(f Facts) (highest, lowest cve.Priority) {
	switch {
	case !f.InInventory, f.Affected == cve.No:
		// Not ours, or we already run a fixed version: nothing to do.
		return cve.P4, cve.P4
	case f.KEV:
		// Exploited in the wild and we run it: always the top priority.
		return cve.P1, cve.P1
	}
	highest = cve.P1
	if f.Precondition == cve.No {
		// We run it, but not in the configuration the attack needs.
		highest = cve.P3
	}
	if f.Reachable == cve.No {
		// A scan of our code found no call path to the vulnerable function.
		// That lowers the ceiling by one level and no more: static analysis
		// misses reflection and code that was not scanned. It comes after
		// the exploited rule above, so it can never lower that P1. Unknown
		// and "not scanned" change nothing.
		highest = highest.Lower()
	}
	return highest, cve.P4
}

// FallbackPriority decides without a model, from severity and exploitation
// probability, inside the same bounds.
func FallbackPriority(f Facts) cve.Priority {
	p := cve.P4
	switch {
	case f.CVSS >= 9 || f.EPSS >= 0.5:
		p = cve.P2
	case f.CVSS >= 7 || f.EPSS >= 0.1:
		p = cve.P3
	}
	return p.Clamp(Bounds(f))
}

type decideAnswer struct {
	Priority   string  `json:"priority"`
	Rationale  string  `json:"rationale"`
	Confidence float64 `json:"confidence"`
}

// decide asks the model for a priority and a rationale and clamps the
// priority to the rule bounds. If the call fails or the answer is unusable,
// the rules decide alone, so a result is always produced.
func (p *Pipeline) decide(ctx context.Context, rec cve.Record, ext cve.Extraction, m cve.Match, rem *cve.Remediation, f Facts) cve.Decision {
	fallback := cve.Decision{
		Priority:  FallbackPriority(f),
		Rationale: "Decided by rules: the model did not return a usable decision.",
		DecidedBy: "rules",
	}
	system, user, schema := decidePrompt(rec, ext, m, rem, f)
	raw, err := p.call(ctx, p.d.LLM, "decide", system, user, schema)
	if err != nil {
		return fallback
	}
	ans, err := ParseJSON[decideAnswer](raw)
	if err != nil {
		p.observe(Call{Step: "decide", Outcome: OutcomeInvalidJSON})
		return fallback
	}
	proposed, err := cve.ParsePriority(ans.Priority)
	if err != nil {
		p.observe(Call{Step: "decide", Outcome: OutcomeInvalidFields})
		return fallback
	}
	return cve.Decision{
		Priority:   proposed.Clamp(Bounds(f)),
		Rationale:  truncate(strings.TrimSpace(ans.Rationale), maxRationale),
		Confidence: min(max(ans.Confidence, 0), 1),
		DecidedBy:  "model",
	}
}
