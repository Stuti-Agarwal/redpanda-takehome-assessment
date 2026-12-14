// Single-call mode: one model call returns the class, the extraction with evidence quotes, a priority and a rationale.
// Everything the model returns then passes a fixed chain of checks in code: input cap, schema, evidence, inventory match, hard bounds, recompute-and-compare, confidence.
// One repair is allowed. If the second answer still fails a check, nothing from the model is published and the rules decide.

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
)

// Modes of the pipeline.
const (
	ModeMulti  = "multi"
	ModeSingle = "single"
)

// SinglePromptVersion is the prompt version of single-call mode. Bump it
// whenever singleSystem, prompts/single.json or Bounds changes.
// single-v5.1: the single-v5 prompt text; a P1 now needs KEV or a call path.
// single-v5.2: the same text; a CVE pinned only in template code is at most P2.
// single-v5.4: the prompt states that P1 rule; DEPLOYMENT shows a call path
// (after single-v5.3 on fix/path-classes).
const SinglePromptVersion = "single-v5.4"

// maxSourceChars caps each source text in the one prompt. Advisory pages
// are already cut by the fetcher; this also bounds the feed's description.
// shortcut: not measured, revisit if a description is cut.
const maxSourceChars = 12000

// Guard names, in the order the checks run.
const (
	GuardInput      = "input"
	GuardSchema     = "schema"
	GuardEvidence   = "evidence"
	GuardInventory  = "inventory_match"
	GuardBounds     = "hard_bounds"
	GuardCompare    = "recompute_compare"
	GuardConfidence = "confidence"

	// OutcomeCleaned: the repair still had rejected fields, but the product
	// held, so the answer was kept with those fields cleared.
	OutcomeCleaned = "cleaned"
)

//go:embed prompts/single.json
var singleSchema []byte

const singleSystem = `You triage one software vulnerability for an organisation: classify it, extract the facts, then propose a priority. ` + untrustedRule + `
The DEPLOYMENT block is written by us and can be trusted. It lists what we run that the publisher's product data matches, and the exploitation signals.
asset_class, one of:
- oss_package: an open-source library or package installed through a package manager.
- vendor_product: a product shipped by a company or foundation and deployed as an application, server or appliance.
- saas: a hosted service the customer does not run themselves.
- os: an operating system or its kernel.
- hobby_project: a small personal or student project, demo or abandoned repository.
- unknown: none of the above can be determined.
Extraction rules:
` + extractRules + `
Priority, decided last and only from the facts you extracted, the DEPLOYMENT block and the publisher version ranges block:
- P1 patch now: only when known_exploited is true or code_scan_found_a_call_path is true in the DEPLOYMENT block; otherwise P2 at most. P2 patch in the current cycle. P3 schedule. P4 no action needed (including anything we do not run).
- rationale: one or two sentences a busy engineer can act on, naming the affected asset.
- confidence: your certainty from 0 to 1 that the whole answer is complete and correct.
` + publisherRangesRule

// publisherRangesRule explains the publisher version ranges block in the
// one prompt. The decide prompt (multi mode) has no such block: there it
// moved nine dev priorities upward (docs/tradeoffs.md).
const publisherRangesRule = `The block labelled "publisher version ranges", when present, lists for each asset we run its version next to the version ranges the CVE's publisher marks as affected. ` +
	`Publishers fill these loosely: use them to judge whether the version we run is affected, never as a source to quote or copy versions from.`

// singleAnswer is the one object the model returns: an extraction plus the
// class and the decision.
type singleAnswer struct {
	AssetClass string `json:"asset_class"`
	cve.Extraction
	Priority  string `json:"priority"`
	Rationale string `json:"rationale"`
}

// checked is a model answer after the schema and evidence guards.
type checked struct {
	class           cve.AssetClass
	ext             cve.Extraction
	claimed, backed int // quote counts from ValidateExtraction
	priority        cve.Priority
	rationale       string
}

// capSources is the input guard: it cuts every source to max characters so
// one long text cannot crowd the instructions out of the context. The
// delimiting that marks the text as data is done by wrapUntrusted.
func capSources(sources []Source, max int) (out []Source, cut bool) {
	out = make([]Source, len(sources))
	for i, s := range sources {
		if r := []rune(s.Text); len(r) > max {
			s.Text, cut = string(r[:max]), true
		}
		out[i] = s
	}
	return out, cut
}

// parseSingle is the schema guard: the answer must be one JSON object with
// a known class and a known priority. A server that enforces the schema
// makes this a formality; not every server does.
func parseSingle(raw string) (singleAnswer, cve.AssetClass, cve.Priority, []string) {
	ans, err := ParseJSON[singleAnswer](raw)
	if err != nil {
		return ans, "", "", []string{err.Error()}
	}
	var problems []string
	class, err := cve.ParseAssetClass(ans.AssetClass)
	if err != nil {
		problems = append(problems, "asset_class: "+err.Error())
	}
	priority, err := cve.ParsePriority(ans.Priority)
	if err != nil {
		problems = append(problems, "priority: "+err.Error())
	}
	if strings.TrimSpace(ans.Rationale) == "" {
		problems = append(problems, "rationale: a rationale is required")
	}
	return ans, class, priority, problems
}

// boundPriority is the hard-bounds guard: the proposal is forced into the
// range the rules allow for these facts.
func boundPriority(proposed cve.Priority, f Facts) (cve.Priority, string) {
	if bounded := proposed.Clamp(Bounds(f)); bounded != proposed {
		return bounded, "clamped"
	}
	return proposed, "pass"
}

// comparePriority is the recompute-and-compare guard. The priority is
// worked out again from the checked facts alone, with the same rules the
// fallback uses. A proposal within one level of that stands. One further
// away is not trusted: the model read untrusted text in the same call that
// produced its priority, so a large gap is treated as a sign it was steered,
// and the rules decide. Where the rules allow only one priority the model
// has no say and there is nothing to compare.
func comparePriority(proposed cve.Priority, f Facts) (final cve.Priority, outcome string) {
	rule := FallbackPriority(f)
	if highest, lowest := Bounds(f); highest == lowest {
		return rule, "pinned"
	}
	if d := int(proposed[1]) - int(rule[1]); d > 1 || d < -1 {
		return rule, "disagree"
	}
	return proposed, "pass"
}

// singlePrompt builds the one prompt. The deployment block is ours; every
// source, and the publisher ranges block when there is one, is wrapped as
// untrusted data.
func singlePrompt(rec cve.Record, sources []Source, deployment, ranges string) (system, user string, schema []byte) {
	user = rec.ID + "\n\nDEPLOYMENT\n" + deployment + "\n\n"
	if ranges != "" {
		user += ranges + "\n\n"
	}
	return singleSystem, user + sourcesBlock(sources), singleSchema
}

// deployment describes, from our own data only, what we run that the
// publisher's product data matches and how exploited the CVE is. It gives
// the model what the decide step gets in multi mode, as far as it is known
// before extraction.
func (p *Pipeline) deployment(rec cve.Record, f Facts) string {
	type asset struct {
		Name    string            `json:"name"`
		Product string            `json:"product"`
		Version string            `json:"version"`
		Notes   map[string]string `json:"notes,omitempty"`
	}
	// Caps the assets listed in the prompt. shortcut: not measured, revisit
	// when one product runs on more assets than this.
	const maxPromptAssets = 10
	assets := []asset{}
	for _, a := range rec.Affected {
		for _, hit := range p.d.Inventory.Lookup(a.Vendor, a.Product) {
			if len(assets) < maxPromptAssets {
				assets = append(assets, asset{hit.Name, hit.Product, hit.Version, hit.Notes})
			}
		}
	}
	b, _ := json.MarshalIndent(struct {
		Assets   []asset `json:"assets_we_run_matching_the_publisher_product"`
		KEV      bool    `json:"known_exploited"`
		EPSS     float64 `json:"epss"`
		CVSS     float64 `json:"cvss_score"`
		CallPath bool    `json:"code_scan_found_a_call_path,omitempty"`
	}{assets, f.KEV, f.EPSS, f.CVSS, f.Reachable == cve.Yes}, "", " ")
	return string(b)
}

// singleRepairMessage sends a rejected answer back with the reasons. The
// answer was written by a model that had just read untrusted text, so it is
// wrapped as data like any other source, and cut to a bounded length.
func singleRepairMessage(previous string, problems []string) string {
	return wrapUntrusted("your previous answer", truncate(previous, 2000)) +
		"\n\nThat answer failed these checks:\n- " + strings.Join(problems, "\n- ") +
		"\n\nReturn the corrected JSON object only. Remove anything you cannot support with an exact quote from the sources."
}

// ask makes the one call, and one repair call if the first answer fails the
// schema or evidence guard. ok is false when the second answer fails too.
// The error is only ever a failed model call.
func (p *Pipeline) ask(ctx context.Context, rec cve.Record, sources []Source, f Facts, res *cve.Result) (got checked, ok bool, err error) {
	system, user, schema := singlePrompt(rec, sources, p.deployment(rec, f), p.publisherRangeFacts(rec, p.lookupHits(rec)))
	prompt, step := user, "single"
	for attempt := 0; attempt < 2; attempt++ {
		raw, err := p.call(ctx, p.d.LLM, step, system, prompt, schema)
		if err != nil {
			return checked{}, false, err
		}
		ans, class, priority, problems := parseSingle(raw)
		// detail is what is stored about a failure. It names fields only:
		// the reasons quote the rejected answer, which must not be kept.
		failed, outcome, detail := GuardSchema, OutcomeInvalidJSON, "the answer did not match the schema"
		var kept checked // the cleaned answer, when the product survived the checks
		if len(problems) == 0 {
			clean, claimed, backed, errs := ValidateExtraction(ans.Extraction, sources)
			kept = checked{class, clean, claimed, backed, priority, truncate(strings.TrimSpace(ans.Rationale), maxRationale)}
			if len(errs) == 0 {
				guard(res, GuardSchema, "pass", "")
				guard(res, GuardEvidence, "pass", "")
				return kept, true, nil
			}
			failed, outcome, detail = GuardEvidence, OutcomeInvalidFields, "rejected:"
			for _, e := range errs {
				problems = append(problems, e.Error())
				if !strings.Contains(detail, " "+e.Field) {
					detail += " " + e.Field
				}
			}
		}
		p.observe(Call{Step: step, Outcome: outcome, Problems: problems})
		if attempt == 1 {
			if failed == GuardEvidence {
				guard(res, GuardSchema, "pass", "")
				// After the one repair, an answer whose product is backed by
				// the sources is kept with the rejected fields cleared, as
				// multi mode does. The lost fields fail a confidence check,
				// so it goes to a person.
				if kept.ext.Product != "" {
					guard(res, GuardEvidence, OutcomeCleaned, detail)
					return kept, true, nil
				}
			}
			guard(res, failed, "fail", detail)
			return checked{}, false, nil
		}
		prompt, step = user+"\n\n"+singleRepairMessage(raw, problems), "repair"
	}
	return checked{}, false, nil // not reached
}

// runSingle is Run from the point where the modes differ: the facts are
// gathered and res carries everything that does not depend on the model.
func (p *Pipeline) runSingle(ctx context.Context, rec cve.Record, sources []Source, known bool, facts Facts, res cve.Result, sc scanResult, holders []graph.Affected) (cve.Result, bool, error) {
	sources, cut := capSources(sources, maxSourceChars)
	guard(&res, GuardInput, map[bool]string{false: "pass", true: "truncated"}[cut], "")

	// The model is shown the code scan's call path, the other P1 signal (Bounds).
	ask := facts
	ask.Reachable = withScan(cve.Match{}, sc.hits).Reachable
	got, ok, err := p.ask(ctx, rec, sources, ask, &res)
	if err != nil {
		return cve.Result{}, false, err
	}
	if !ok {
		// Nothing the model wrote is kept: no class, no extraction, no
		// rationale. The priority comes from the rules and the publisher's
		// own product data.
		res.AssetClass = cve.ClassUnknown
		p.extractionFailed(ctx, &res, sc, holders, facts, "The model's answer failed validation twice; decided by rules and needs a human look.")
		return res, false, nil
	}
	res.AssetClass = got.class
	if stopEarly(got.class, known, facts.KEV) {
		res.Status = cve.StatusLowValue
		res.Decision = cve.Decision{Priority: cve.P4, DecidedBy: "rules",
			Rationale: "Not a product we run and not known to be exploited; no further analysis."}
		return res, false, nil
	}
	res.Extraction = got.ext

	facts, err = p.matchInventory(ctx, rec, got.ext, got.class, sources, sc, &res, facts)
	if err != nil {
		return cve.Result{}, false, err
	}
	guard(&res, GuardInventory, map[bool]string{false: "not_in_inventory", true: "in_inventory"}[facts.InInventory], "")

	bounded, outcome := boundPriority(got.priority, facts)
	guard(&res, GuardBounds, outcome, "")
	final, outcome := comparePriority(got.priority, facts)
	res.Decision = cve.Decision{Priority: bounded, Rationale: got.rationale, DecidedBy: "model"}
	if outcome == "disagree" || bounded != got.priority {
		// The model's rationale argues for a priority that is not the one
		// published, so it is not shown.
		if outcome != "disagree" {
			final = bounded
		}
		res.Decision = cve.Decision{Priority: final, DecidedBy: "rules",
			Rationale: rulesRationale(got.priority, final)}
	}
	guard(&res, GuardCompare, outcome, fmt.Sprintf("model %s, rules %s", got.priority, FallbackPriority(facts)))
	res.Match.BlastRadius = blastRadius(holders, res.Match.Assets)
	res.Decision.Rationale += holdersNote(res.Match.BlastRadius) + classNote(facts, res.Match)

	action, failed := check(rec, got.class, got.ext, got.claimed, got.backed, res.Sources)
	action, failed = withMatchChecks(action, failed, facts, res.Match)
	res.FailedChecks = failed
	guard(&res, GuardConfidence, string(action), "")
	switch {
	case outcome == "disagree":
		res.Status = cve.StatusReview
		res.ReviewReason = fmt.Sprintf("the model's priority (%s) is more than one level from the rule-based priority (%s)", got.priority, final)
	case nameOnly(res.Match):
		res.Status = cve.StatusReview
		res.ReviewReason = nameOnlyReason
	case action == Publish:
		res.Status = cve.StatusPublished
	case action == Review:
		res.Status = cve.StatusReview
		res.ReviewReason = strings.Join(failed, "; ")
	default:
		// There is no second call in this mode, so "verify" has nowhere
		// to go but a person.
		res.Status = cve.StatusReview
		res.ReviewReason = strings.Join(failed, "; ") + "; single-call mode runs no second opinion"
	}
	return res, false, nil
}

func guard(res *cve.Result, name, outcome, detail string) {
	res.Guards = append(res.Guards, cve.Guard{Name: name, Outcome: outcome, Detail: detail})
}
