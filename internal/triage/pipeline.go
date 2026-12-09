// Pipeline, Deps, Options and New.
// Run executes the steps in order: skip-if-unchanged, fetch, route, extract, match, remediate, decide, score, branch.
// Returns the Result, a skip flag, or an error (only for a failed dependency, never for bad model output).

package triage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cvetriage/internal/config"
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
	Weights    config.Weights
	Thresholds config.Thresholds
	MaxRepairs int
	Model      string // recorded on every result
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
	// The KEV table is read here, at decision time. The flag on the record
	// was stamped earlier and can predate a KEV addition.
	kev, err := p.d.KEV.Listed(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("kev lookup: %w", err)
	}
	kev = kev || rec.Signals.KEV

	hash := rec.InputHash(kev)
	unchanged, err := p.d.Seen.Unchanged(ctx, rec.ID, hash, PromptVersion)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("unchanged lookup: %w", err)
	}
	if unchanged {
		return cve.Result{}, true, nil
	}

	// Enrich: the advisory text is what the feed does not include.
	docs := p.d.Fetcher.Advisories(ctx, rec.References, firstVendor(rec))
	sources := []source{{name: "nvd", text: rec.Description}}
	if listed := publisherProducts(rec); listed != "" {
		sources = append(sources, source{name: "publisher product list", text: listed})
	}
	for _, d := range docs {
		sources = append(sources, source{name: "advisory", text: d.Text})
	}

	res = cve.Result{
		CVEID:         rec.ID,
		Signals:       rec.Signals,
		Sources:       docs,
		Reason:        rec.Reason,
		Model:         p.o.Model,
		PromptVersion: PromptVersion,
		InputHash:     hash,
		TriagedAt:     p.o.Now().UTC(),
		Version:       rec.Version,
	}
	res.Signals.KEV = kev
	// Until extraction says otherwise, "do we run it?" is answered from the
	// publisher's own product data, so an exploited CVE in a product we run
	// keeps its P1 even if extraction fails.
	known := p.publisherProductInInventory(rec)
	facts := Facts{KEV: kev, InInventory: known, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown}

	// Step 1: route.
	class, routeConf, answered, err := p.route(ctx, rec, sources)
	if err != nil {
		return cve.Result{}, false, err
	}
	res.AssetClass = class
	if answered && stopEarly(class, known, kev) {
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
		res.Decision = cve.Decision{Priority: FallbackPriority(facts), DecidedBy: "rules",
			Rationale: "The affected product could not be extracted reliably; needs a human look."}
		return res, false, nil
	}
	res.Extraction = got.ext

	// Steps 3 and 4: match against the inventory and suggest a fix. No model.
	res.Match = match.Match(p.d.Inventory, got.ext)
	res.Remediation = match.Remediate(res.Match, got.ext, class)
	// Only a real inventory match refines the facts. If the extracted name
	// matched nothing but the publisher's product did, "we run it, affected
	// unknown" stands, so an exploited CVE is not ruled down to P4 by a
	// model that named the product differently.
	if res.Match.InInventory {
		facts.InInventory = true
		facts.Affected = res.Match.Affected
		facts.Precondition = res.Match.PreconditionMet
	}

	// Step 5: decide inside the rule bounds.
	res.Decision = p.decide(ctx, rec, got.ext, res.Match, res.Remediation, facts)

	// Step 6: score and branch.
	res.Decision.Confidence = Score(Inputs{
		Coverage:  got.coverage,
		Model:     got.ext.Confidence,
		Agreement: agreement(rec, class, got.ext),
		Source:    sourceQuality(docs),
	}, p.o.Weights)

	switch Branch(res.Decision.Confidence, p.o.Thresholds) {
	case Publish:
		res.Status = cve.StatusPublished
	case Review:
		res.Status = cve.StatusReview
	case Verify:
		// A failed second opinion is no reason to lose the first: the
		// result goes to review, unless the worker is shutting down.
		agreed, err := p.verify(ctx, rec, sources, got.ext)
		if err != nil && ctx.Err() != nil {
			return cve.Result{}, false, err
		}
		res.Status = cve.StatusReview
		if agreed {
			res.Status = cve.StatusPublished
		}
	}
	return res, false, nil
}

// call runs one model call and reports it to the Observe hook.
func (p *Pipeline) call(ctx context.Context, llm LLM, step, system, user string, schema []byte) (string, error) {
	start := p.o.Now()
	raw, err := llm.Complete(ctx, system, user, schema)
	p.observe(Call{Step: step, Outcome: OutcomeCalled, Duration: p.o.Now().Sub(start), Err: err})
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
