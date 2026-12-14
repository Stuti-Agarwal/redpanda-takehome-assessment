// Bounds: the hard rules as the most and least urgent priority allowed (KEV + in inventory is P1; not in inventory is P4; precondition not met is at most P3; without KEV, P1 needs a call path from our code; template code and dev dependencies at most P2, test folders at most P3). A scan's "not reachable" never lowers them; see notReached.
// decide: the model proposes a priority and rationale; a proposal outside the bounds is clamped and decided by rules.
// FallbackPriority decides from rules alone when the model's answer is unusable; the result records decided_by.

package triage

import (
	"context"
	"fmt"
	"slices"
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
	// Class is the kind of code holding the affected packages, the most
	// urgent when there are several (classOf). It caps Bounds.
	Class Class
	EPSS  float64
	CVSS  float64
	// EPSSUnknown: the EPSS lookup failed, so EPSS is 0 but unknown.
	EPSSUnknown bool
	// Unsettled names the ranges dropped because the model did not settle
	// which bound their own quote states (settleBounds). It sends the result
	// to review when we hold the product.
	Unsettled []string
}

// maxRationale bounds model-written text that is stored and shown on the page.
// shortcut: not measured, revisit if rationales are cut mid-reason.
const maxRationale = 500

// Bounds returns the most urgent and least urgent priority the rules allow.
// README "How the priority is set" and internal/api/web/detail.html state these bounds in words; change all three together.
// The model chooses inside this range and can never move outside it,
// whatever it reads in an advisory.
func Bounds(f Facts) (highest, lowest cve.Priority) {
	ceiling := ceilings[f.Class]
	switch {
	case !f.InInventory:
		// Not ours: nothing to do.
		return cve.P4, cve.P4
	case f.KEV:
		// Exploited in the wild and we hold it: the top priority its class
		// allows, even when the versions say we run a fixed one. That answer
		// comes from range data that can be read wrong (a lone version taken
		// as exact), so it sends the result to review (reasonKEVNotAffected)
		// instead of letting an exploited CVE drop to P4.
		return ceiling, ceiling
	case f.Affected == cve.No:
		// We already run a fixed version: nothing to do.
		return cve.P4, cve.P4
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
	// The class caps what the signals allow ("P1" sorts before "P4").
	return max(highest, ceiling), cve.P4
}

// Class is the kind of code an asset sits in, by how directly the product
// runs it. The zero value is product code.
type Class string

const (
	Product  Class = ""
	Template Class = "template" // under a template directory (templateDirs)
	Dev      Class = "dev"      // a dev dependency in its manifest (match.Asset.Dev)
	Test     Class = "test"     // under a test folder (testDirs)
)

// ceilings are the most urgent priority each class allows. Both P1 signals,
// KEV and a call path, are about code the product runs, so only product
// code reaches P1. Template code (users copy it) and dev dependencies (the
// frontend build and CI, where the deploy tokens are) still reach users or
// the release, so they get the highest level left without a P1 signal, P2,
// where advisory text alone tops out. Test-folder code runs only in the test
// suite: the next level down, P3, above P4 for what we do not hold.
var ceilings = map[Class]cve.Priority{Product: cve.P1, Template: cve.P2, Dev: cve.P2, Test: cve.P3}

// templateDirs name directories of code a project hands to its users to copy,
// not code it runs: Connect keeps its agent starter project in
// internal/agent/template. A manifest marks a project root, so one in such a
// directory is that copyable project, not a package of the product.
// Exact names only: internal/templating is product code.
var templateDirs = map[string]bool{
	"template": true, "templates": true, "example": true, "examples": true,
	"scaffold": true, "scaffolds": true, "sample": true, "samples": true,
}

// testDirs name folders whose code runs only in the test suite: tests,
// fixtures, __tests__ and spec, plus test, the singular that mocha and
// Maven use by default. Exact names only: internal/testing is product code.
// testdata never gets here: the scan leaves it out of the inventory.
var testDirs = map[string]bool{"tests": true, "test": true, "fixtures": true, "__tests__": true, "spec": true}

// inDirs reports whether a manifest path (relative to its repository) has a
// directory named in dirs, any case. An image's source is a name, not a path.
func inDirs(source string, dirs map[string]bool) bool {
	if strings.HasPrefix(source, "image:") {
		return false
	}
	parts := strings.Split(source, "/")
	return slices.ContainsFunc(parts[:len(parts)-1], func(d string) bool { return dirs[strings.ToLower(d)] })
}

// assetClass is the class of one asset: a test folder in its manifest path,
// then a template directory, then the manifest's dev flag. An asset with no
// source was declared, not scanned, and is product code unless marked dev.
func assetClass(a cve.AssetHit) Class {
	switch {
	case inDirs(a.Source, testDirs):
		return Test
	case inDirs(a.Source, templateDirs):
		return Template
	case a.Dev:
		return Dev
	}
	return Product
}

// classOf is the class of the most urgent asset the CVE may affect: product,
// then template and dev, then test. When none may be affected, the class of
// the most urgent asset held, which caps a known-exploited CVE (Bounds).
func classOf(assets []cve.AssetHit) Class {
	noneAffected := !slices.ContainsFunc(assets, func(a cve.AssetHit) bool { return a.Affected != cve.No })
	class, found := Product, false
	for _, a := range assets {
		if a.Affected == cve.No && !noneAffected {
			continue
		}
		if c := assetClass(a); !found || ceilings[c] < ceilings[class] {
			class = c
		}
		found = true
	}
	return class
}

// classNotes say why a class is capped; %s is the manifests, then the cap.
var classNotes = map[Class]string{
	Template: "Pinned only in template code (%s): the product does not run it, users who copy it do, so the rules allow at most %s.",
	Dev:      "Dev dependency (%s): not in the runtime, runs in CI and the frontend build, so the rules allow at most %s.",
	Test:     "Test folder (%s): runs only in the test suite, so the rules allow at most %s.",
}

// classNote says why the priority was capped, for the rationale, naming the
// manifests of every affected asset at the CVE's level, or "" when no cap
// applies.
func classNote(f Facts, m cve.Match) string {
	if f.Class == Product || !f.InInventory || f.Affected == cve.No {
		return ""
	}
	sources := map[Class][]string{}
	for _, a := range m.Assets {
		if c := assetClass(a); a.Affected != cve.No && ceilings[c] == ceilings[f.Class] {
			sources[c] = append(sources[c], a.Repo+"/"+a.Source)
		}
	}
	var note string
	for _, c := range []Class{Template, Dev, Test} {
		if s := sources[c]; len(s) > 0 {
			slices.Sort(s)
			note += " " + fmt.Sprintf(classNotes[c], strings.Join(slices.Compact(s), ", "), ceilings[c])
		}
	}
	return note
}

// FallbackPriority decides without a model, from severity and exploitation
// probability, inside the same bounds.
func FallbackPriority(f Facts) cve.Priority {
	// An unknown EPSS may be high, so it does not lower the priority.
	epss := f.EPSS
	if f.EPSSUnknown {
		epss = 1
	}
	return cve.ScoreBand(f.CVSS, epss).Clamp(Bounds(f))
}

type decideAnswer struct {
	Priority   string  `json:"priority"`
	Rationale  string  `json:"rationale"`
	Confidence float64 `json:"confidence"`
}

// decide asks the model for a priority and a rationale and clamps the
// priority to the rule bounds. If the answer is unusable, the rules decide
// alone. A failed model call is returned as the error, with that same rules
// decision, so the worker holds the record instead of storing it.
func (p *Pipeline) decide(ctx context.Context, rec cve.Record, ext cve.Extraction, m cve.Match, rem *cve.Remediation, f Facts) (cve.Decision, error) {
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
			return fallback, nil
		}
		return cve.Decision{Priority: proposed.Clamp(Bounds(f)), Rationale: factsRationale(m, rem, f), DecidedBy: "classifier"}, nil
	}
	raw, err := p.call(ctx, p.d.LLM, "decide", system, user, schema)
	if err != nil {
		return fallback, err
	}
	ans, err := ParseJSON[decideAnswer](raw)
	if err != nil {
		p.observe(Call{Step: "decide", Outcome: OutcomeInvalidJSON})
		return fallback, nil
	}
	proposed, err := cve.ParsePriority(ans.Priority)
	if err != nil {
		p.observe(Call{Step: "decide", Outcome: OutcomeInvalidFields})
		return fallback, nil
	}
	if bounded := proposed.Clamp(Bounds(f)); bounded != proposed {
		// The model's rationale argues for a priority that is not the one
		// published, so it is not shown (as in single mode).
		return cve.Decision{Priority: bounded, DecidedBy: "rules", Rationale: rulesRationale(proposed, bounded)}, nil
	}
	return cve.Decision{
		Priority:  proposed,
		Rationale: truncate(strings.TrimSpace(ans.Rationale), maxRationale),
		DecidedBy: "model",
	}, nil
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
// the worker does not. On a failed call it returns the rules' decision.
func (p *Pipeline) Redecide(ctx context.Context, rec cve.Record, res cve.Result) cve.Decision {
	f := Facts{KEV: res.Signals.KEV, InInventory: res.Match.InInventory, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown, EPSSUnknown: rec.Signals.EPSSUnavailable}
	if f.InInventory {
		f.Affected, f.Precondition, f.Reachable = res.Match.Affected, res.Match.PreconditionMet, res.Match.Reachable
		f.Class = classOf(res.Match.Assets)
	}
	d, _ := p.decide(ctx, rec, res.Extraction, res.Match, res.Remediation, f)
	return d
}
