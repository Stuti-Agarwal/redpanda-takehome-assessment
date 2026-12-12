// Pipeline, Deps, Options and New.
// Run executes the steps in order: skip-if-unchanged, fetch, route, extract, match, remediate, decide, score, branch.
// Returns the Result, a skip flag, or an error (only for a failed dependency, never for bad model output).

package triage

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
)

// Deps are the outside systems the pipeline talks to, as interfaces.
type Deps struct {
	LLM       LLM
	Verifier  LLM // model used for the second opinion; may be the same as LLM
	Fetcher   Fetcher
	KEV       KEV
	Seen      Seen
	Inventory *match.Inventory
	// Reach is an optional code-scan report (REACH_PATH); nil means none.
	Reach *reach.Index
	// Vulns is an optional OSV report (VULNS_PATH); nil means none.
	Vulns *osv.Index
	// Graph is the optional multi-repository graph; nil means none.
	Graph Graph
}

// Options are the tunable parts of the pipeline.
type Options struct {
	Weights    Weights
	Thresholds Thresholds
	MaxRepairs int
	Model      string // recorded on every result
	// ReleaseNotes lets the breaking-change step fetch a package's release
	// page from GitHub (RELEASE_NOTES_FETCH). Off: the version rules decide alone.
	ReleaseNotes bool
	// Observe, when set, is told about every model call and every rejected
	// answer. Metrics and the benchmark both hang off this one hook, so
	// this package needs no metrics library.
	Observe func(Call)
	// Now is the clock; tests replace it.
	Now func() time.Time
}

// Outcomes reported through Options.Observe.
const (
	OutcomeCalled        = "called"         // a model call finished (see Err)
	OutcomeInvalidJSON   = "invalid_json"   // the answer could not be parsed
	OutcomeInvalidFields = "invalid_fields" // parsed, but failed validation
)

// Call describes one model call or one rejected answer.
type Call struct {
	Step     string // route, extract, repair, decide
	Outcome  string
	Duration time.Duration
	Err      error
}

// Pipeline triages one CVE at a time. It holds no per-record state, so one
// Pipeline is shared by every partition's goroutine.
type Pipeline struct {
	d Deps
	o Options
	// links caches same-package answers; see SamePackage.
	links sync.Map
	// breaks caches breaking-change answers; see Breaking.
	breaks sync.Map
}

// New returns a Pipeline.
func New(d Deps, o Options) *Pipeline {
	if d.Verifier == nil {
		d.Verifier = d.LLM
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Pipeline{d: d, o: o}
}

// Run triages one record. skip is true when the same input was already
// triaged with the current prompts, in which case there is no result.
//
// An error means a dependency failed (the store or the model endpoint) and
// the record should be retried. Bad model output is never an error: it
// produces a result with status extraction_failed or review.
func (p *Pipeline) Run(ctx context.Context, rec cve.Record) (res cve.Result, skip bool, err error) {
	// One record is handled by one goroutine, so the tally needs no lock.
	cost := &tally{}
	ctx = context.WithValue(ctx, tallyKey{}, cost)
	defer func() {
		res.ModelCalls, res.ModelSeconds = cost.calls, cost.took.Seconds()
	}()
	// The KEV table is read here, at decision time. The flag on the record
	// was stamped earlier and can predate a KEV addition.
	kev, err := p.d.KEV.Listed(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("kev lookup: %w", err)
	}
	kev = kev || rec.Signals.KEV

	hash := rec.InputHash(kev)
	// A scan verdict is part of the input: when it changes, the stored
	// result no longer counts as "already triaged".
	// Every repository's verdict counts, not only the strongest: a second
	// repository that starts to hold the package changes the affected set.
	for _, f := range p.d.Reach.Findings(rec.ID) {
		hash += "+reach:" + f.Repo + "/" + f.Module + "@" + f.FoundVersion + "=" + string(f.Reachable)
	}
	for _, v := range p.d.Vulns.ByCVE(rec.ID) {
		hash += "+osv:" + v.ID + "@" + v.Repo + "/" + v.Package + "@" + v.Version
	}
	var holders []graph.Affected
	if p.d.Graph != nil {
		if holders, err = p.d.Graph.BlastRadius(ctx, rec.ID); err != nil {
			return cve.Result{}, false, fmt.Errorf("graph lookup: %w", err)
		}
		hash += holdersHash(holders)
	}
	priorHash, priorPrompt, priorPriority, err := p.d.Seen.Prior(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("prior lookup: %w", err)
	}
	if priorHash == hash && priorPrompt == Prompts {
		return cve.Result{}, true, nil
	}

	// Enrich: the advisory text is what the feed does not include.
	docs := p.d.Fetcher.Advisories(ctx, rec.References, firstVendor(rec))
	sources := []Source{{Name: "nvd", Text: rec.Description}}
	if listed := publisherProducts(rec); listed != "" {
		sources = append(sources, Source{Name: "publisher product list", Text: listed})
	}
	for _, d := range docs {
		sources = append(sources, Source{Name: "advisory", Text: d.Text})
	}

	res = cve.Result{
		CVEID:   rec.ID,
		Signals: rec.Signals,
		Sources: docs,
		Reason:  rec.Reason,
		// Read from the sink's table, which trails the topic: two triages
		// of one CVE in quick succession can both see no previous P1 and
		// both alert. A repeat is the safe direction to be wrong in.
		PreviousPriority: cve.Priority(priorPriority),
		Model:            p.o.Model,
		PromptVersion:    Prompts,
		InputHash:        hash,
		TriagedAt:        p.o.Now().UTC(),
		Version:          rec.Version,
	}
	res.Signals.KEV = kev
	// Until extraction says otherwise, "do we run it?" is answered from the
	// publisher's own product data, so an exploited CVE in a product we run
	// keeps its P1 even if extraction fails.
	// A code scan that found this CVE in a module we build is the same
	// answer from better evidence: the module path and version, not a name.
	hits, scanFix, ordered := p.scanHits(rec.ID)
	known := p.publisherProductInInventory(rec) || len(hits) > 0
	facts := Facts{KEV: kev, InInventory: known, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown}

	// Step 1: route.
	class, routeConf, answered, err := p.route(ctx, rec, sources)
	if err != nil {
		return cve.Result{}, false, err
	}
	res.AssetClass = class
	// A package with a close name is reason enough to read the advisory.
	candidate := slices.ContainsFunc(rec.Affected, func(a cve.Affected) bool { return len(p.d.Inventory.Candidates(a.Product)) > 0 })
	if answered && stopEarly(class, known || candidate, kev) {
		res.Status = cve.StatusLowValue
		res.Decision = cve.Decision{Priority: cve.P4, Confidence: routeConf, DecidedBy: "rules",
			Rationale: "Not a product we run and not known to be exploited; no further analysis."}
		return res, false, nil
	}

	// Step 2: extract, with repair.
	got, err := p.extract(ctx, p.d.LLM, rec, sources, false)
	if err != nil {
		return cve.Result{}, false, err
	}
	if !got.ok {
		res.Status = cve.StatusExtractionFailed
		// What the scan found does not depend on the model.
		if len(hits) > 0 {
			res.Match = withScan(cve.Match{}, hits)
			res.Remediation = scanRemediation(hits, scanFix, ordered)
			facts.Affected, facts.Reachable = cve.Yes, res.Match.Reachable
			labelLinks(&res.Match)
			p.fixVerdicts(ctx, &res)
		}
		res.Decision = cve.Decision{Priority: FallbackPriority(facts), DecidedBy: "rules",
			Rationale: "The affected product could not be extracted reliably; needs a human look."}
		res.Match.BlastRadius = blastRadius(holders, res.Match.Assets)
		res.Decision.Rationale += holdersNote(res.Match.BlastRadius)
		return res, false, nil
	}
	res.Extraction = got.ext

	// Steps 3 and 4: match against the inventory and suggest a fix. No model.
	res.Match = match.Match(p.d.Inventory, got.ext)
	// The publisher's structured ranges can confirm that a version we run
	// is affected when the advisory text gave no range. They are never used
	// to clear one: publishers fill these fields too loosely for a "not
	// affected" to be trusted over the advisory.
	if res.Match.Affected == cve.Unknown && len(got.ext.AffectedRanges) == 0 {
		byPublisher := got.ext
		byPublisher.AffectedRanges = p.publisherRanges(rec, res.Match.Assets)
		if m := match.Match(p.d.Inventory, byPublisher); m.Affected == cve.Yes {
			res.Match = m
		}
	}
	// The model may name a component (WebKitGTK) where the publisher names
	// the product we run (RHEL 9), or one product of several. Its answer
	// can add to the match, never remove the publisher's: every publisher
	// product we run stays in, as "affected unknown" unless the publisher's
	// own ranges confirm it. The model's versions are not applied to these
	// assets; they belong to the name the model gave.
	byModel := res.Match.InInventory && res.Match.Affected != cve.No
	other := cve.Extraction{Preconditions: got.ext.Preconditions, Mitigation: got.ext.Mitigation}
	for _, a := range rec.Affected {
		other.Vendor, other.Product, other.AffectedRanges = a.Vendor, a.Product, nil
		m := match.Match(p.d.Inventory, other)
		other.AffectedRanges = p.publisherRanges(rec, m.Assets)
		if c := match.Match(p.d.Inventory, other); c.Affected == cve.Yes {
			m = c
		}
		res.Match = merge(res.Match, m)
	}
	// Packages whose name is only close to the advisory's: the model says
	// whether they are the same software, code decides the rest.
	res.Match = p.linkNames(ctx, rec, got.ext, sources, res.Match, hits, kev)
	if ctx.Err() != nil {
		return cve.Result{}, false, ctx.Err()
	}
	byModel = res.Match.InInventory && res.Match.Affected != cve.No && (byModel ||
		slices.ContainsFunc(res.Match.Assets, func(a cve.AssetHit) bool { return a.LinkedBy == "model" }))
	// The model's fixed versions fit only an asset the model's name matched.
	if byModel {
		res.Remediation = match.Remediate(res.Match, got.ext, class)
	} else {
		res.Remediation = match.Remediate(res.Match, cve.Extraction{Mitigation: got.ext.Mitigation}, class)
	}
	res.Match = withScan(res.Match, hits)
	labelLinks(&res.Match)
	if fix := scanRemediation(hits, scanFix, ordered); fix != nil && (res.Remediation == nil || res.Remediation.Action != cve.ActionBump) {
		res.Remediation = fix
	}
	p.fixVerdicts(ctx, &res)
	if ctx.Err() != nil {
		return cve.Result{}, false, ctx.Err()
	}
	if res.Match.InInventory {
		facts.InInventory = true
		facts.Affected = res.Match.Affected
		facts.Precondition = res.Match.PreconditionMet
		facts.Reachable = res.Match.Reachable
		if len(hits) > 0 {
			// The repository whose code calls the vulnerable function, if any does.
			worst := hits[max(0, slices.IndexFunc(hits, func(h cve.AssetHit) bool { return h.Reachable == cve.Yes }))]
			res.Match.ReachSymbols, res.Match.ReachRepo = p.symbolsFor(rec.ID, worst), worst.Repo
		}
	} else {
		// A close name the model rejected is not something we run.
		facts.InInventory = false
	}

	// Step 5: decide inside the rule bounds.
	res.Decision = p.decide(ctx, rec, got.ext, res.Match, res.Remediation, facts)
	res.Match.BlastRadius = blastRadius(holders, res.Match.Assets)
	res.Decision.Rationale += holdersNote(res.Match.BlastRadius)

	// Step 6: score and branch.
	res.Decision.Confidence = Score(Inputs{
		Coverage:  got.coverage,
		Model:     got.ext.Confidence,
		Agreement: agreement(rec, class, got.ext),
		Source:    sourceQuality(docs),
	}, p.o.Weights)

	// "Not reachable" goes to a person before the score is looked at, so no
	// second extraction is spent on a result that is reviewed anyway.
	if reason := notReached(facts, res.Match); reason != "" {
		res.Status, res.ReviewReason = cve.StatusReview, reason
	} else {
		switch Branch(res.Decision.Confidence, p.o.Thresholds) {
		case Publish:
			res.Status = cve.StatusPublished
		case Review:
			res.Status = cve.StatusReview
			res.ReviewReason = "confidence is below the review threshold"
		case Verify:
			// A failed second opinion is no reason to lose the first: the
			// result goes to review, unless the worker is shutting down.
			agreed, err := p.verify(ctx, rec, sources, got.ext)
			switch {
			case err != nil && ctx.Err() != nil:
				return cve.Result{}, false, err
			case err != nil:
				res.Status = cve.StatusReview
				res.ReviewReason = "the second extraction did not run: " + truncate(err.Error(), 200)
			case !agreed:
				res.Status = cve.StatusReview
				res.ReviewReason = "the second extraction disagreed with the first"
			default:
				res.Status = cve.StatusPublished
			}
		}
	}
	if res.Status == cve.StatusPublished && nameOnlyMatch(res.Match) {
		res.Status = cve.StatusReview
		res.ReviewReason = "matched only on a package name with no publisher; confirm it is the same software"
	}
	if open := openNames(res.Match); open != "" && res.Status != cve.StatusReview {
		res.Status = cve.StatusReview
		res.ReviewReason = "possible match not confirmed: " + truncate(open, 200)
	}
	// Last, so this reason replaces any other: it is the one a person must act on.
	if kept := keptNames(res.Match); kept != "" {
		res.Status = cve.StatusReview
		res.ReviewReason = "the model said " + truncate(kept, 200) + " is not the same software; the match was kept because the CVE is known exploited. Confirm it."
	}
	return res, false, nil
}

// tally adds up what one record cost in model calls. It travels in the
// context so the steps need no extra parameter.
type tally struct {
	calls int
	took  time.Duration
}

type tallyKey struct{}

// call runs one model call and reports it to the Observe hook.
func (p *Pipeline) call(ctx context.Context, llm LLM, step, system, user string, schema []byte) (string, error) {
	start := p.o.Now()
	raw, err := llm.Complete(ctx, system, user, schema)
	took := p.o.Now().Sub(start)
	if t, ok := ctx.Value(tallyKey{}).(*tally); ok {
		t.calls++
		t.took += took
	}
	p.observe(Call{Step: step, Outcome: OutcomeCalled, Duration: took, Err: err})
	if err != nil {
		return "", fmt.Errorf("%s: %w", step, err)
	}
	return raw, nil
}

func (p *Pipeline) observe(c Call) {
	if p.o.Observe != nil {
		p.o.Observe(c)
	}
}

// merge adds to m the assets of add that m does not hold yet.
func merge(m, add cve.Match) cve.Match {
	for _, h := range add.Assets {
		if i := slices.IndexFunc(m.Assets, func(have cve.AssetHit) bool { return have.Name == h.Name }); i >= 0 {
			// A vendor compared under another name settles the name-only doubt.
			m.Assets[i].NameOnly = m.Assets[i].NameOnly && h.NameOnly
			continue
		}
		if !m.InInventory {
			m.InInventory, m.Affected, m.PreconditionMet = true, cve.No, cve.No
		}
		m.Assets = append(m.Assets, h)
		if h.Affected == cve.Yes || (h.Affected == cve.Unknown && m.Affected == cve.No) {
			m.Affected = h.Affected
		}
		if h.Precondition == cve.Yes || (h.Precondition == cve.Unknown && m.PreconditionMet == cve.No) {
			m.PreconditionMet = h.Precondition
		}
	}
	return m
}

// publisherProductInInventory reports whether any product named by the
// CVE's publisher is something we run. It is the only inventory signal
// available before extraction.
func (p *Pipeline) publisherProductInInventory(rec cve.Record) bool {
	for _, a := range rec.Affected {
		if len(p.d.Inventory.Lookup(a.Vendor, a.Product)) > 0 {
			return true
		}
	}
	return false
}

// publisherRanges returns the affected ranges the publisher lists for the
// product that matched these assets; ranges of another product in the same
// CVE are left out. A lone version with no upper bound names exactly that
// version in the CVE record format, so it is closed rather than left open.
func (p *Pipeline) publisherRanges(rec cve.Record, matched []cve.AssetHit) []cve.Range {
	var out []cve.Range
	for _, a := range rec.Affected {
		same := slices.ContainsFunc(p.d.Inventory.Lookup(a.Vendor, a.Product), func(asset match.Asset) bool {
			return slices.ContainsFunc(matched, func(h cve.AssetHit) bool { return h.Name == asset.Name })
		})
		if !same {
			continue
		}
		for _, r := range a.Ranges {
			if r.ToExcl == "" && r.ToIncl == "" && !strings.ContainsAny(r.From, "<>=") {
				r.ToIncl = r.From
			}
			out = append(out, r)
		}
	}
	return out
}

// publisherProducts lists the vendor and product names the CVE's publisher
// supplied, one per line. It is given to the model as one more source so it
// can use the publisher's exact product name.
func publisherProducts(rec cve.Record) string {
	var b strings.Builder
	for i, a := range rec.Affected {
		if i == 10 || a.Product == "" || a.Product == "n/a" {
			continue
		}
		fmt.Fprintf(&b, "vendor: %s; product: %s\n", a.Vendor, a.Product)
	}
	return strings.TrimSpace(b.String())
}

// firstVendor is the publisher-supplied vendor name, used to recognise the
// vendor's own advisory among the references.
func firstVendor(rec cve.Record) string {
	for _, a := range rec.Affected {
		if a.Vendor != "" && a.Vendor != "n/a" {
			return a.Vendor
		}
	}
	return ""
}
