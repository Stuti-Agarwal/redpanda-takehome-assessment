// Pipeline, Deps, Options and New.
// Run executes the steps in order: skip-if-unchanged, fetch, route, extract, match, remediate, decide, check, branch.
// Returns the Result, a skip flag, or an error (only for a failed dependency, never for bad model output).

package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

// Deps are the outside systems the pipeline talks to, as interfaces.
type Deps struct {
	LLM       LLM
	Verifier  LLM // model used for the second opinion; may be the same as LLM
	Fetcher   Fetcher
	KEV       KEV
	Seen      Seen
	Inventory *match.Inventory
}

// Options are the tunable parts of the pipeline.
type Options struct {
	MaxRepairs int
	// Mode is ModeMulti (route, extract, decide; the default) or ModeSingle
	// (one call, see single.go).
	Mode  string
	Model string // recorded on every result
	// Decide, when set, replaces the decide step's model call: it is given
	// the same checked facts (as the JSON the model would read, and as
	// Facts) and returns a priority, which is still clamped to the rule
	// bounds. The rationale is then written from the facts by code. It is
	// how a classifier or the rules alone can stand in for the model.
	Decide func(ctx context.Context, factsJSON string, f Facts) (cve.Priority, error)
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
	// Problems says why an answer was rejected, for the evaluation's
	// failure report. It can quote the answer, so it is never stored.
	Problems []string
}

// Pipeline triages one CVE at a time. It holds no per-record state, so one
// Pipeline is shared by every partition's goroutine.
type Pipeline struct {
	d Deps
	o Options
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

// promptVersion is stored on every result and compared by the unchanged
// check. Each mode has its own, so switching mode re-triages a CVE instead
// of skipping it as already done.
func (p *Pipeline) promptVersion() string {
	if p.o.Mode == ModeSingle {
		return SinglePromptVersion
	}
	return PromptVersion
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
	priorHash, priorPrompt, priorPriority, err := p.d.Seen.Prior(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("prior lookup: %w", err)
	}
	if priorHash == hash && priorPrompt == p.promptVersion() {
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
		PromptVersion:    p.promptVersion(),
		InputHash:        hash,
		TriagedAt:        p.o.Now().UTC(),
		Version:          rec.Version,
	}
	res.Signals.KEV = kev
	// Until extraction says otherwise, "do we run it?" is answered from the
	// publisher's own product data, so an exploited CVE in a product we run
	// keeps its P1 even if extraction fails.
	known := p.publisherProductInInventory(rec)
	facts := Facts{KEV: kev, InInventory: known, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown}

	if p.o.Mode == ModeSingle {
		return p.runSingle(ctx, rec, sources, known, facts, res)
	}

	// Step 1: route.
	class, answered, err := p.route(ctx, rec, sources)
	if err != nil {
		return cve.Result{}, false, err
	}
	res.AssetClass = class
	if answered && stopEarly(class, known, kev) {
		res.Status = cve.StatusLowValue
		res.Decision = cve.Decision{Priority: cve.P4, DecidedBy: "rules",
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
		res.Decision = cve.Decision{Priority: FallbackPriority(facts), DecidedBy: "rules",
			Rationale: "The affected product could not be extracted reliably; needs a human look."}
		return res, false, nil
	}
	res.Extraction = got.ext

	// Steps 3 and 4: match against the inventory and suggest a fix. No model.
	facts = p.matchInventory(rec, got.ext, class, &res, facts)

	// Step 5: decide inside the rule bounds.
	res.Decision = p.decide(ctx, rec, got.ext, res.Match, res.Remediation, facts)

	// Step 6: check and branch.
	action, failed := check(rec, class, got.ext, got.claimed, got.backed, docs)
	res.FailedChecks = failed
	switch {
	case nameOnly(res.Match):
		res.Status = cve.StatusReview
		res.ReviewReason = nameOnlyReason
	case action == Publish:
		res.Status = cve.StatusPublished
	case action == Review:
		res.Status = cve.StatusReview
		res.ReviewReason = strings.Join(failed, "; ")
	case action == Verify:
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
	return res, false, nil
}

// matchInventory fills in res.Match and res.Remediation from a validated
// extraction and the publisher's product data, and returns the facts with
// what the match established. No model is involved, and both modes use it.
func (p *Pipeline) matchInventory(rec cve.Record, ext cve.Extraction, class cve.AssetClass, res *cve.Result, facts Facts) Facts {
	res.Match = match.Match(p.d.Inventory, ext)
	// The publisher's structured ranges can confirm that a version we run
	// is affected when the advisory text gave no range. They are never used
	// to clear one: publishers fill these fields too loosely for a "not
	// affected" to be trusted over the advisory.
	if res.Match.Affected == cve.Unknown && len(ext.AffectedRanges) == 0 {
		byPublisher := ext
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
	other := cve.Extraction{Preconditions: ext.Preconditions, Mitigation: ext.Mitigation}
	for _, a := range rec.Affected {
		other.Vendor, other.Product, other.AffectedRanges = a.Vendor, a.Product, nil
		m := match.Match(p.d.Inventory, other)
		other.AffectedRanges = p.publisherRanges(rec, m.Assets)
		if c := match.Match(p.d.Inventory, other); c.Affected == cve.Yes {
			m = c
		}
		res.Match = merge(res.Match, m)
	}
	// The model's fixed versions fit only an asset the model's name matched.
	if byModel {
		res.Remediation = match.Remediate(res.Match, ext, class)
	} else {
		res.Remediation = match.Remediate(res.Match, cve.Extraction{Mitigation: ext.Mitigation}, class)
	}
	if res.Match.InInventory {
		facts.InInventory = true
		facts.Affected = res.Match.Affected
		facts.Precondition = res.Match.PreconditionMet
	}
	return facts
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

// merge adds to m the assets of add that m does not hold yet. An asset both
// hold keeps m's answer, but is marked name-only if add found it that way.
func merge(m, add cve.Match) cve.Match {
	for _, h := range add.Assets {
		if i := slices.IndexFunc(m.Assets, func(have cve.AssetHit) bool { return have.Name == h.Name }); i >= 0 {
			if h.MatchedBy != "" {
				m.Assets = slices.Clone(m.Assets)
				m.Assets[i].MatchedBy = h.MatchedBy
			}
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

// publisherRangeFacts puts, for each asset, the version we run next to the
// ranges the publisher marks affected for its product. The ranges come from
// the CVE record, so the block is wrapped as untrusted data and cut to the
// size of one source. "" when the publisher lists none for these assets.
func (p *Pipeline) publisherRangeFacts(rec cve.Record, assets []cve.AssetHit) string {
	type entry struct {
		Asset   string      `json:"asset"`
		Version string      `json:"version_we_run"`
		Ranges  []cve.Range `json:"publisher_affected_ranges"`
	}
	var out []entry
	for _, h := range assets {
		if r := p.publisherRanges(rec, []cve.AssetHit{h}); len(r) > 0 {
			out = append(out, entry{h.Name, h.Version, r})
		}
	}
	if len(out) == 0 {
		return ""
	}
	b, _ := json.MarshalIndent(out, "", " ")
	return wrapUntrusted("publisher version ranges", truncate(string(b), maxSourceChars))
}

// lookupHits lists, once each, the assets the publisher's product data
// matches: what single mode has in place of the match step.
func (p *Pipeline) lookupHits(rec cve.Record) []cve.AssetHit {
	var hits []cve.AssetHit
	for _, a := range rec.Affected {
		for _, asset := range p.d.Inventory.Lookup(a.Vendor, a.Product) {
			if !slices.ContainsFunc(hits, func(h cve.AssetHit) bool { return h.Name == asset.Name }) {
				hits = append(hits, cve.AssetHit{Name: asset.Name, Version: asset.Version})
			}
		}
	}
	return hits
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
