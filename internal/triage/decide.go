// Bounds: the hard rules as the most and least urgent priority allowed (KEV + in inventory is P1; not in inventory is P4; precondition not met is at most P3; without KEV, P1 needs a call path from our code). A scan's "not reachable" never lowers them; see notReached.
// decide: the model proposes a priority and rationale; a proposal outside the bounds is clamped and decided by rules.
// FallbackPriority decides from rules alone when the model call fails; the result records decided_by.

package triage

import (
	"context"
	"fmt"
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
	// vulnerable function?". Empty when no scan covered the CVE. "yes" is
	// a P1 signal (Bounds); "no" never lowers the bounds, it sends the
	// result to review (notReached).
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
	// A P1 needs a rule signal: KEV (above) or a call path to the flaw.
	// Advisory text alone, read by the model, cannot make one.
	highest = cve.P2
	if f.Reachable == cve.Yes {
		highest = cve.P1
	}
	if f.Precondition == cve.No {
		// We run it, but not in the configuration the attack needs.
		highest = cve.P3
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
	if p.o.Decide != nil {
		start := p.o.Now()
		proposed, err := p.o.Decide(ctx, user, f)
		p.observe(Call{Step: "decide", Outcome: OutcomeCalled, Duration: p.o.Now().Sub(start), Err: err})
		if err != nil || proposed.Clamp(cve.P1, cve.P4) != proposed {
			return fallback
		}
		return cve.Decision{Priority: proposed.Clamp(Bounds(f)), Rationale: factsRationale(m, rem, f), DecidedBy: "classifier"}
	}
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
	if bounded := proposed.Clamp(Bounds(f)); bounded != proposed {
		// The model's rationale argues for a priority that is not the one
		// published, so it is not shown (as in single mode).
		return cve.Decision{Priority: bounded, DecidedBy: "rules", Rationale: rulesRationale(proposed, bounded)}
	}
	return cve.Decision{
		Priority:  proposed,
		Rationale: truncate(strings.TrimSpace(ans.Rationale), maxRationale),
		DecidedBy: "model",
	}
}

// rulesRationale is the rationale of a decision the rules took over from
// the model, in both modes.
func rulesRationale(proposed, final cve.Priority) string {
	return fmt.Sprintf("Decided by rules: the model proposed %s and the rules give %s.", proposed, final)
}

// factsRationale writes the rationale from checked facts when no model
// wrote one: which assets, whether they are affected, and what to do.
func factsRationale(m cve.Match, rem *cve.Remediation, f Facts) string {
	if !m.InInventory {
		return "Not a product we run."
	}
	names := make([]string, len(m.Assets))
	for i, a := range m.Assets {
		names[i] = a.Name
	}
	s := strings.Join(names, ", ") + ": affected " + string(m.Affected)
	if f.KEV {
		s += ", known to be exploited"
	}
	if rem != nil {
		s += "; suggested action: " + string(rem.Action)
	}
	return s + "."
}

// Redecide runs only the decide step again on a stored result, so different
// deciders can be compared on the same extraction. The evaluation uses it;
// the worker does not.
func (p *Pipeline) Redecide(ctx context.Context, rec cve.Record, res cve.Result) cve.Decision {
	f := Facts{KEV: res.Signals.KEV, InInventory: res.Match.InInventory, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown}
	if f.InInventory {
		f.Affected, f.Precondition, f.Reachable = res.Match.Affected, res.Match.PreconditionMet, res.Match.Reachable
	}
	return p.decide(ctx, rec, res.Extraction, res.Match, res.Remediation, f)
}
