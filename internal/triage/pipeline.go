// Pipeline, Deps, Options and New.
// Run executes the steps in order: skip-if-unchanged, fetch, route, extract, match, remediate, decide, check, branch.
// Returns the Result, a skip flag, or an error (only for a failed dependency, never for bad model output).

package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/fetch"
	"cvetriage/internal/graph"
	"cvetriage/internal/llm"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/retry"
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
	// Cache keeps model answers across pipelines: the worker builds a new
	// one after every graph load and hands each the same Cache, since
	// neither answer depends on the graph. Nil means a new one.
	Cache *Cache
	// Answers is the answer cache every replica shares (the answer_cache
	// table), read on a Cache miss. Nil means only the Cache.
	Answers Answers
}

// Cache holds the same-package, breaking-change and release-notes fix
// answers in this process. It is the first level: a miss reads Deps.Answers.
type Cache struct{ links, breaks, notes memo }

// maxMemo caps each in-process answer cache. An answer is at most one model reply,
// LLM_MAX_TOKENS (1,024) tokens at about 4 bytes each, so 4 KiB. A full cache
// holds 1,024 x 4 KiB = 4 MiB and the three about 12 MiB, under 5% of the
// worker's 256 MiB mem_limit (docker-compose.yml; the worker sets no GOMEMLIMIT).
// Past the cap an arbitrary answer is dropped here; the shared table still
// holds it, so it costs a database read, not a model call.
const maxMemo = 1024

// cached is one kind of cached answer: its in-process memo, its kind in
// answer_cache and the version of the prompt that produces it.
type cached struct {
	m            *memo
	kind, prompt string
}

// answerKey is an answer's key in both caches. The model and the prompt
// version are part of it, so a new LLM_MODEL, VERIFY_MODEL or prompt never
// reuses an answer another gave. Hashed, since the parts can hold NUL and
// raw hash bytes, which Postgres text refuses.
func (p *Pipeline) answerKey(c cached, key string) string {
	sum := sha256.Sum256([]byte(p.answerModel() + "\x00" + c.prompt + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

// answerModel is the model that gives the cached answers: every one comes
// from the Verifier.
func (p *Pipeline) answerModel() string {
	if p.o.VerifyModel != "" {
		return p.o.VerifyModel
	}
	return p.o.Model
}

// recall returns the cached answer for key: from this process, else from the
// shared table, which then fills this process's memo. A failed or unreadable
// read is a miss, reported through Observe: it costs a model call, never the record.
func recall[T any](ctx context.Context, p *Pipeline, c cached, key string) (T, bool) {
	k := p.answerKey(c, key)
	if v, ok := c.m.Load(k); ok {
		return v.(T), true
	}
	var v T
	if p.d.Answers == nil {
		return v, false
	}
	raw, err := p.d.Answers.Answer(ctx, c.kind, k)
	if err == nil && raw == nil {
		return v, false
	}
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil {
		if ctx.Err() == nil { // a read cut short by shutdown is not worth a warning
			p.observe(Call{Step: c.kind, Outcome: OutcomeCacheReadFailed, Err: err})
		}
		var zero T // not what a bad row half-filled
		return zero, false
	}
	c.m.Store(k, v)
	return v, true
}

// remember caches v under key in this process and adds it to the record's
// Answers, which the worker sends on to the shared table.
func (p *Pipeline) remember(ctx context.Context, c cached, key string, v any) {
	k := p.answerKey(c, key)
	c.m.Store(k, v)
	t, ok := ctx.Value(tallyKey{}).(*tally)
	if !ok {
		return
	}
	// The values are structs of strings and string slices: Marshal cannot fail.
	raw, _ := json.Marshal(v)
	t.answers = append(t.answers, cve.Answer{Kind: c.kind, Key: k, Model: p.answerModel(), PromptVersion: c.prompt, Value: raw})
}

// memo is a map safe for concurrent use that drops an arbitrary entry when a
// new key would pass maxMemo. A dropped answer only costs a model call.
type memo struct {
	mu sync.Mutex
	m  map[string]any
}

func (c *memo) Load(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *memo) Store(key string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]any{}
	}
	if _, ok := c.m[key]; !ok && len(c.m) >= maxMemo {
		for k := range c.m { // map order is unspecified: an arbitrary entry goes
			delete(c.m, k)
			break
		}
	}
	c.m[key] = v
}

// Options are the tunable parts of the pipeline.
type Options struct {
	MaxRepairs int
	// Mode is ModeMulti (route, extract, decide; the default) or ModeSingle
	// (one call, see single.go).
	Mode  string
	Model string // recorded on every result
	// VerifyModel is the Verifier's model, part of every cached answer's key;
	// empty means Model.
	VerifyModel string
	// ReleaseNotes lets the breaking-change step fetch a package's release
	// page from GitHub (RELEASE_NOTES_FETCH). Off: the version rules decide alone.
	ReleaseNotes bool
	// Decide, when set, replaces the decide step's model call: it is given
	// the same checked facts (as the JSON the model would read, and as
	// Facts) and returns a priority, which is still clamped to the rule
	// bounds. The rationale is then written from the facts by code. It is
	// how a classifier or the rules alone can stand in for the model.
	Decide func(ctx context.Context, factsJSON string, f Facts) (cve.Priority, error)
	// VerifyRetry is how often the second extraction is tried when its call
	// fails, and how long to wait between tries. Only that step runs again;
	// the first result is kept. The zero value tries once.
	VerifyRetry retry.Policy
	// Observe, when set, is told about every model call and every rejected
	// answer. Metrics and the benchmark both hang off this one hook, so
	// this package needs no metrics library.
	Observe func(Call)
	// Now is the clock; tests replace it.
	Now func() time.Time
}

// VerifyError starts the review reason of a result whose second extraction
// never ran.
const VerifyError = "verify_error"

// Outcomes reported through Options.Observe.
const (
	OutcomeCalled          = "called"            // a model call finished (see Err)
	OutcomeInvalidJSON     = "invalid_json"      // the answer could not be parsed
	OutcomeInvalidFields   = "invalid_fields"    // parsed, but failed validation
	OutcomeVerifyFailed    = "verify_failed"     // a try of the second extraction failed (see Err)
	OutcomeVerifyExhausted = "verify_exhausted"  // verify gave up: the result goes to review
	OutcomeCacheReadFailed = "cache_read_failed" // the shared answer cache could not be read (see Err): the model is asked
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
	// CVE and Attempt are set on the verify outcomes, so the warning names
	// the record and the try.
	CVE     string
	Attempt int
}

// Pipeline triages one CVE at a time. It holds no per-record state, so one
// Pipeline is shared by every partition's goroutine.
type Pipeline struct {
	d Deps
	o Options
	// links caches same-package answers; see SamePackages.
	links cached
	// breaks caches breaking-change answers; see Breaking.
	breaks cached
	// notes caches release-notes fix answers; see FixFromNotes.
	notes cached
}

// New returns a Pipeline.
func New(d Deps, o Options) *Pipeline {
	if d.Verifier == nil {
		d.Verifier = d.LLM
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if d.Cache == nil {
		d.Cache = &Cache{}
	}
	return &Pipeline{d: d, o: o,
		links:  cached{&d.Cache.links, "link", LinkPromptVersion},
		breaks: cached{&d.Cache.breaks, "breaking", BreakingPromptVersion},
		notes:  cached{&d.Cache.notes, "notes", NotesPromptVersion},
	}
}

// promptVersion is stored on every result and compared by the unchanged
// check. Each mode has its own, so switching mode re-triages a CVE instead
// of skipping it as already done.
func (p *Pipeline) promptVersion() string {
	if p.o.Mode == ModeSingle {
		return SinglePrompts
	}
	return Prompts
}

// keepsEPSS reports whether rec differs from the stored result only in that
// EPSS was unavailable this time: its hash with the stored EPSS put back
// matches the stored hash, which also proves the stored result had EPSS.
// Re-triaging it would replace a decision made with EPSS by one made without.
func (p *Pipeline) keepsEPSS(rec cve.Record, kev bool, priorEPSS float64, priorHash, rest string) bool {
	if !rec.Signals.EPSSUnavailable {
		return false
	}
	rec.Signals.EPSS, rec.Signals.EPSSUnavailable = priorEPSS, false
	return rec.InputHash(kev)+rest == priorHash
}

// Run triages one record. skip is true when the same input was already
// triaged with the current prompts and model, in which case there is no result.
//
// An error means a dependency failed (the store or the model endpoint) and
// the record should be retried. That includes a model call in the middle of
// the record (link, breaking, decide): a result stored without its answer
// would be skipped as already triaged on every replay. Bad model output is
// never an error: it produces a result with status extraction_failed or
// review.
//
// A prompt longer than the model's context is the record's own and fails the
// same way on every try, so it is not returned as an error: the record is
// triaged again without the advisory pages, and if that is still too long
// the rules decide (extraction_failed).
func (p *Pipeline) Run(ctx context.Context, rec cve.Record) (res cve.Result, skip bool, err error) {
	// One record is handled by one goroutine, so the tally needs no lock.
	cost := &tally{}
	ctx = context.WithValue(ctx, tallyKey{}, cost)
	defer func() {
		res.ModelCalls, res.ModelSeconds, res.Answers = cost.calls, cost.took.Seconds(), cost.answers
	}()
	res, skip, err = p.run(ctx, rec, true)
	if errors.Is(err, llm.ErrContextLength) {
		if res, skip, err = p.run(ctx, rec, false); err == nil && !skip {
			res.Decision.Rationale += " The advisory pages were left out: with them the prompt was longer than the model's context."
		}
	}
	return res, skip, err
}

// run is Run with or without the advisory pages. With pages, a prompt over
// the model's context is returned as llm.ErrContextLength for Run to retry.
func (p *Pipeline) run(ctx context.Context, rec cve.Record, pages bool) (res cve.Result, skip bool, err error) {
	// The KEV table is read here, at decision time. The flag on the record
	// was stamped earlier and can predate a KEV addition.
	kev, err := p.d.KEV.Listed(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("kev lookup: %w", err)
	}
	kev = kev || rec.Signals.KEV

	base := rec.InputHash(kev)
	hash := base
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
	var sc scanResult
	sc.hits, sc.fix, sc.ordered = p.scanHits(rec.ID)
	hash += p.inventoryHash(rec, sc.hits)
	priorHash, priorPrompt, priorModel, priorPriority, priorEPSS, err := p.d.Seen.Prior(ctx, rec.ID)
	if err != nil {
		return cve.Result{}, false, fmt.Errorf("prior lookup: %w", err)
	}
	// Another model (the -text fallback at start, or a new LLM_MODEL) may
	// answer differently, so its results are not reused.
	if priorPrompt == p.promptVersion() && priorModel == p.o.Model && (priorHash == hash || p.keepsEPSS(rec, kev, priorEPSS, priorHash, hash[len(base):])) {
		return cve.Result{}, true, nil
	}

	// Enrich: the advisory text is what the feed does not include.
	var docs []cve.Document
	if pages {
		docs = p.d.Fetcher.Advisories(ctx, rec.References, FirstVendor(rec))
	}
	// Without pages, or with none to drop, a prompt over the context is final.
	final := len(docs) == 0
	// Cleaned like a fetched advisory; the length cap is the text's own, so
	// nothing is cut.
	sources := []Source{{Name: "nvd", Text: fetch.Sanitize(rec.Description, len(rec.Description))}}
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
		Input:            rec,
	}
	res.Signals.KEV = kev
	// Until extraction says otherwise, "do we run it?" is answered from the
	// publisher's own product data, so an exploited CVE in a product we run
	// keeps its P1 even if extraction fails.
	// A code scan that found this CVE in a module we build is the same
	// answer from better evidence: the module path and version, not a name.
	known := p.publisherProductInInventory(rec) || len(sc.hits) > 0
	facts := Facts{KEV: kev, InInventory: known, EPSS: rec.Signals.EPSS, CVSS: rec.Signals.CVSSScore,
		Affected: cve.Unknown, Precondition: cve.Unknown, EPSSUnknown: rec.Signals.EPSSUnavailable}
	// A package with a close name is reason enough to read the advisory.
	candidate := slices.ContainsFunc(rec.Affected, func(a cve.Affected) bool {
		c, _ := p.d.Inventory.Candidates([]string{a.Vendor}, a.Product)
		return len(c) > 0
	})

	if p.o.Mode == ModeSingle {
		got, skip, err := p.runSingle(ctx, rec, sources, known || candidate, facts, res, sc, holders)
		if errors.Is(err, llm.ErrContextLength) && final {
			res.AssetClass = cve.ClassUnknown
			return p.promptTooLong(ctx, res, sc, holders, facts, err)
		}
		return got, skip, err
	}

	// Step 1: route.
	class, answered, err := p.route(ctx, rec, sources)
	res.AssetClass = class
	if errors.Is(err, llm.ErrContextLength) && final {
		return p.promptTooLong(ctx, res, sc, holders, facts, err)
	}
	if err != nil {
		return cve.Result{}, false, err
	}
	if answered && stopEarly(class, known || candidate, kev) {
		res.Status = cve.StatusLowValue
		res.Decision = cve.Decision{Priority: cve.P4, DecidedBy: "rules",
			Rationale: "Not a product we run and not known to be exploited; no further analysis."}
		return res, false, nil
	}

	// Step 2: extract, with repair.
	got, err := p.extract(ctx, p.d.LLM, rec, sources, false)
	if errors.Is(err, llm.ErrContextLength) && final {
		return p.promptTooLong(ctx, res, sc, holders, facts, err)
	}
	if err != nil {
		return cve.Result{}, false, err
	}
	if !got.ok {
		if err := p.extractionFailed(ctx, &res, sc, holders, facts, "The affected product could not be extracted reliably; needs a human look."); err != nil {
			return cve.Result{}, false, err
		}
		return res, false, nil
	}
	res.Extraction = got.ext

	// Steps 3 and 4: match against the inventory and suggest a fix. No model.
	facts, err = p.matchInventory(ctx, rec, got.ext, class, sources, sc, &res, facts)
	if err != nil {
		return cve.Result{}, false, err
	}
	markRepoOrg(res.Sources, res.Match.Assets)

	// Step 5: decide inside the rule bounds.
	// The settled extraction, as stored: the model does not argue from a
	// precondition or bound the verifier did not confirm.
	if res.Decision, err = p.decide(ctx, rec, res.Extraction, res.Match, res.Remediation, facts); err != nil {
		return cve.Result{}, false, err
	}
	res.Match.BlastRadius = blastRadius(holders, res.Match.Assets)
	res.Decision.Rationale += holdersNote(res.Match.BlastRadius) + classNote(facts, res.Match)

	// Step 6: check and branch.
	action, failed := check(rec, class, got.ext, got.claimed, got.backed, got.dropped, docs)
	action, failed = withMatchChecks(action, failed, facts, res.Match)
	res.FailedChecks = failed
	switch action {
	case Publish:
		res.Status = cve.StatusPublished
	case Review:
		res.Status = cve.StatusReview
		res.ReviewReason = strings.Join(failed, "; ")
	case Verify:
		// A failed second opinion is no reason to lose the first: only this
		// step is tried again (VerifyRetry), and if it never runs the result
		// goes to review, unless the worker is shutting down. A 4xx the
		// request itself causes (retry.Permanent) goes to review at once.
		// A verifier on the main model's breaker gets ErrOpen while it is
		// open, and only the consumer's gate probes and closes it, so a
		// retry here would be refused again: the record is held instead,
		// like any other call the breaker refuses.
		var agreed bool
		var refused error
		tries := 0
		err := retry.Do(ctx, p.o.VerifyRetry, func(ctx context.Context) error {
			tries++
			var err error
			agreed, err = p.verify(ctx, rec, sources, got.ext)
			switch {
			case errors.Is(err, llm.ErrOpen):
				refused = err
				return retry.Permanent(err)
			case err != nil && ctx.Err() == nil:
				p.observe(Call{Step: "verify", Outcome: OutcomeVerifyFailed, Err: err, CVE: rec.ID, Attempt: tries})
			}
			return err
		})
		switch {
		case refused != nil:
			// Not wrapped in Permanent: the consumer dead-letters those.
			return cve.Result{}, false, refused
		case err != nil && ctx.Err() != nil:
			return cve.Result{}, false, err
		case err != nil:
			p.observe(Call{Step: "verify", Outcome: OutcomeVerifyExhausted, Err: err, CVE: rec.ID, Attempt: tries})
			res.Status = cve.StatusReview
			res.ReviewReason = fmt.Sprintf("%s: the second extraction did not run (tries: %d): %s", VerifyError, tries, truncate(err.Error(), 200))
		case !agreed:
			res.Status = cve.StatusReview
			res.ReviewReason = "the second extraction disagreed with the first"
		default:
			res.Status = cve.StatusPublished
		}
	}
	return res, false, nil
}

// scanResult is what the code and OSV scans tied to one CVE; see scanHits.
type scanResult struct {
	hits    []cve.AssetHit
	fix     string // the scanner's fixed version
	ordered bool   // false when fix is a distribution version
}

// extractionFailed fills in a result whose extraction failed in either
// mode. What the scan found does not depend on the model; the rules decide.
// The error is a failed breaking-change call.
func (p *Pipeline) extractionFailed(ctx context.Context, res *cve.Result, sc scanResult, holders []graph.Affected, facts Facts, rationale string) error {
	res.Status = cve.StatusExtractionFailed
	if len(sc.hits) > 0 {
		res.Match = withScan(cve.Match{}, sc.hits)
		res.Remediation = scanRemediation(sc.hits, sc.fix, sc.ordered)
		facts.Affected, facts.Reachable = cve.Yes, res.Match.Reachable
		facts.Class = classOf(res.Match.Assets)
		labelLinks(&res.Match)
		if err := p.fixVerdicts(ctx, res); err != nil {
			return err
		}
		markRepoOrg(res.Sources, res.Match.Assets)
	}
	res.Decision = cve.Decision{Priority: FallbackPriority(facts), DecidedBy: "rules", Rationale: rationale}
	if facts.EPSSUnknown && !facts.KEV {
		res.FailedChecks = append(res.FailedChecks, reasonEPSSUnavailable)
	}
	res.Match.BlastRadius = blastRadius(holders, res.Match.Assets)
	res.Decision.Rationale += holdersNote(res.Match.BlastRadius) + classNote(facts, res.Match)
	return nil
}

// promptTooLong stores a record whose prompt the model server refused as
// longer than its context. Sent again it fails the same way, and dead-lettered
// it would drop out of triage, so the rules decide and the reason is kept.
func (p *Pipeline) promptTooLong(ctx context.Context, res cve.Result, sc scanResult, holders []graph.Affected, facts Facts, err error) (cve.Result, bool, error) {
	why := "The prompt was longer than the model's context length (" + truncate(err.Error(), 300) + "); decided by rules and needs a human look."
	if err := p.extractionFailed(ctx, &res, sc, holders, facts, why); err != nil {
		return cve.Result{}, false, err
	}
	return res, false, nil
}

// matchInventory fills in res.Match and res.Remediation from a validated
// extraction, the publisher's product data and the scans, and returns the
// facts with what the match established. Both modes use it. The only model
// calls are the narrow questions: which bound a range states and whether
// a precondition is the advisory's (confirm.go), same-package and
// breaking-change. The error is a failed model call or the context's.
func (p *Pipeline) matchInventory(ctx context.Context, rec cve.Record, ext cve.Extraction, class cve.AssetClass, sources []Source, sc scanResult, res *cve.Result, facts Facts) (Facts, error) {
	var err error
	// The extracted ranges judge only assets held under the extracted name,
	// so a CVE we hold nothing under it for does not pay for the question.
	if p.heldUnder(rec, ext) {
		if ext, facts.Unsettled, err = p.settleBounds(ctx, ext); err != nil {
			return facts, err
		}
	}
	res.Extraction.AffectedRanges = ext.AffectedRanges
	if ext, err = p.settlePreconditions(ctx, ext); err != nil {
		return facts, err
	}
	// Stored as settled: a precondition the verifier did not confirm did not
	// cap the priority, so the result must not list it.
	res.Extraction.Preconditions = ext.Preconditions
	// Each asset is judged on the text's ranges and the publisher's for its
	// product together (match.Affected): either may say yes or no, a range
	// bounded at both ends outweighs one that is not, and a range with no
	// upper bound counts only when nothing says where the flaw ends.
	if res.Match, err = p.judge(ctx, rec, ext.AffectedRanges, match.Match(p.d.Inventory, ext)); err != nil {
		return facts, err
	}
	// The model may name a component (WebKitGTK) where the publisher names
	// the product we run (RHEL 9), or one product of several. Its answer
	// can add to the match, never remove the publisher's: every publisher
	// product we run stays in, judged on the publisher's ranges alone
	// ("affected unknown" when it lists none). The model's versions are not
	// applied to these assets; they belong to the name the model gave.
	byModel := res.Match.InInventory && res.Match.Affected != cve.No
	other := cve.Extraction{Preconditions: ext.Preconditions, Mitigation: ext.Mitigation}
	for _, a := range rec.Affected {
		other.Vendor, other.Product = a.Vendor, a.Product
		judged, err := p.judge(ctx, rec, nil, match.Match(p.d.Inventory, other))
		if err != nil {
			return facts, err
		}
		res.Match = merge(res.Match, judged)
	}
	// Packages whose name is only close to the advisory's: the model says
	// whether they are the same software, code decides the rest.
	if res.Match, err = p.linkNames(ctx, rec, ext, sources, res.Match, sc.hits, facts.KEV); err != nil {
		return facts, err
	}
	byModel = res.Match.InInventory && res.Match.Affected != cve.No && (byModel ||
		slices.ContainsFunc(res.Match.Assets, func(a cve.AssetHit) bool { return a.LinkedBy == "model" || a.LinkedBy == LinkedOnRecheck }))
	// The model's fixed versions fit only an asset the model's name matched.
	if byModel {
		res.Remediation = match.Remediate(res.Match, ext, class)
	} else {
		res.Remediation = match.Remediate(res.Match, cve.Extraction{Mitigation: ext.Mitigation}, class)
	}
	// No usable fix in the text: the publisher's range for the asset Remediate
	// chose may still name one. Upgrade, never bump: the fixer opens pull
	// requests only for a bump, and a publisher bound need not be a release.
	if r := res.Remediation; r != nil && r.Action == cve.ActionMitigate {
		if i := slices.IndexFunc(res.Match.Assets, func(a cve.AssetHit) bool { return a.Affected != cve.No }); i >= 0 {
			if to := match.FixFromRanges(r.From, p.publisherRanges(rec, res.Match.Assets[i:i+1])); to != "" {
				r.Action, r.To = cve.ActionUpgrade, to
			}
		}
	}
	res.Match = withScan(res.Match, sc.hits)
	labelLinks(&res.Match)
	if fix := scanRemediation(sc.hits, sc.fix, sc.ordered); fix != nil && (res.Remediation == nil || res.Remediation.Action != cve.ActionBump) {
		res.Remediation = fix
	}
	if err := p.fixVerdicts(ctx, res); err != nil {
		return facts, err
	}
	// A fetch cut short by shutdown is not an error, but its result is partial.
	if ctx.Err() != nil {
		return facts, ctx.Err()
	}
	if res.Match.InInventory {
		facts.InInventory = true
		facts.Affected = res.Match.Affected
		facts.Precondition = res.Match.PreconditionMet
		facts.Reachable = res.Match.Reachable
		facts.Class = classOf(res.Match.Assets)
		if len(sc.hits) > 0 {
			// The repository whose code calls the vulnerable function, if any does.
			worst := sc.hits[max(0, slices.IndexFunc(sc.hits, func(h cve.AssetHit) bool { return h.Reachable == cve.Yes }))]
			res.Match.ReachSymbols, res.Match.ReachRepo = p.symbolsFor(rec.ID, worst), worst.Repo
		}
	} else {
		// A close name the model rejected is not something we run.
		facts.InInventory = false
	}
	return facts, nil
}

// tally adds up what one record cost in model calls, and the answers it
// added to the cache. It travels in the context so the steps need no extra parameter.
type tally struct {
	calls   int
	took    time.Duration
	answers []cve.Answer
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
// An asset is one version in one manifest: copies in other manifests stay
// apart, so each keeps its class (classOf).
func merge(m, add cve.Match) cve.Match {
	for _, h := range add.Assets {
		if i := slices.IndexFunc(m.Assets, func(have cve.AssetHit) bool {
			return have.Name == h.Name && have.Version == h.Version && have.Repo == h.Repo && have.Source == h.Source
		}); i >= 0 {
			// A vendor compared under another name settles the name-only doubt.
			if nameOnly := m.Assets[i].NameOnly && h.NameOnly; h.MatchedBy != "" || nameOnly != m.Assets[i].NameOnly {
				m.Assets = slices.Clone(m.Assets)
				m.Assets[i].NameOnly = nameOnly
				if h.MatchedBy != "" {
					m.Assets[i].MatchedBy = h.MatchedBy
				}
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

// judge judges each asset of m again with judgeHit and sums up m. The
// error is judgeHit's.
func (p *Pipeline) judge(ctx context.Context, rec cve.Record, text []cve.Range, m cve.Match) (cve.Match, error) {
	if !m.InInventory {
		return m, nil
	}
	m.Assets = slices.Clone(m.Assets)
	m.Affected, m.PreconditionMet = cve.No, cve.No
	for i := range m.Assets {
		h := &m.Assets[i]
		if err := p.judgeHit(ctx, rec, text, h); err != nil {
			return m, err
		}
		if h.Affected == cve.Yes || h.Affected == cve.Unknown && m.Affected == cve.No {
			m.Affected = h.Affected
		}
		if h.Affected != cve.No && (h.Precondition == cve.Yes || h.Precondition == cve.Unknown && m.PreconditionMet == cve.No) {
			m.PreconditionMet = h.Precondition
		}
	}
	return m, nil
}

// judgeHit sets whether h is affected from the text's ranges and the
// publisher's for its product. When only a range with no upper bound holds
// h's version, the package's release notes may name the fix that closes it;
// if they do not, h.OpenEnded says why and the result goes to review. The
// error is a failed release-notes model call (FixFromNotes).
func (p *Pipeline) judgeHit(ctx context.Context, rec cve.Record, text []cve.Range, h *cve.AssetHit) error {
	defer match.NotBelowFloor(h) // every return below
	pub := p.publisherRanges(rec, []cve.AssetHit{*h})
	h.OpenEnded, h.NotesFix = "", ""
	// The publisher marks this very version not affected: nothing to weigh.
	for _, a := range p.publisherEntries(rec, []cve.AssetHit{*h}) {
		if match.Unaffected(h.Version, a.Unaffected) {
			h.Affected = cve.No
			return nil
		}
		// An entry with defaultStatus affected that lists only unaffected
		// ranges (as Red Hat publishes) marks every other version affected:
		// a range holding exactly h's version says so to match.Affected.
		if a.DefaultStatus == "affected" && len(a.Ranges) == 0 && match.OutsideUnaffected(h.Version, a.Unaffected) {
			pub = append(pub, cve.Range{From: h.Version, ToIncl: h.Version})
		}
	}
	affected, open := match.Affected(h.Version, text, pub, "")
	h.Affected = affected
	if !open {
		return nil
	}
	fixes, why, err := p.FixFromNotes(ctx, rec.ID, *h)
	if err != nil {
		return err
	}
	if len(fixes) > 0 {
		fix := match.FixFor(h.Version, fixes)
		h.Affected, open = match.Affected(h.Version, text, pub, fix)
		if !open {
			h.NotesFix = fix
		}
		// Still open: every fix is below h's version on another line (a backport), or does not compare.
		why = "the release notes name the fix in " + strings.Join(fixes, ", ") + ", none on the line of " + h.Version + " or above it"
	}
	if open {
		h.OpenEnded = why
	}
	return nil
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

// inventoryHash puts the inventory entries the triage reads before any model
// call into the input hash: the publisher's products we run, every asset of
// those product names whatever its vendor (sameName), the packages with a
// close name, and the scan hits. A new match or a new version is then
// a new input. Sorted, so the order of the inventory file does not matter.
// "" when nothing matches, so the hash of a CVE we do not run is unchanged.
// shortcut: an asset that matches only a name the model extracts, not one the
// record lists, is not covered (that name is known only after the model
// runs); hash match.Match on it too if such assets turn out to be common.
func (p *Pipeline) inventoryHash(rec cve.Record, hits []cve.AssetHit) string {
	var facts []string
	add := func(v any) {
		b, _ := json.Marshal(v) // plain structs and string maps: cannot fail
		facts = append(facts, string(b))
	}
	for _, a := range rec.Affected {
		for _, x := range p.d.Inventory.Lookup(a.Vendor, a.Product) {
			add(x)
		}
		for _, x := range p.sameName(a.Product) {
			add(x)
		}
		// The same call as the candidate check in Run, so the hash covers what it reads.
		c, _ := p.d.Inventory.Candidates([]string{a.Vendor}, a.Product)
		for _, x := range c {
			add(x)
		}
	}
	for _, h := range hits {
		add(h)
	}
	if len(facts) == 0 {
		return ""
	}
	slices.Sort(facts)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(facts), "\n")))
	return "+inventory:" + hex.EncodeToString(sum[:])
}

// publisherRanges returns the affected ranges the publisher lists for the
// product that matched these assets; ranges of another product in the same
// CVE are left out. A lone version with no upper bound names exactly that
// version in the CVE record format, so it is closed rather than left open,
// unless the product's default status is affected: then every version no
// entry marks unaffected is affected, and the lone version is where it starts.
func (p *Pipeline) publisherRanges(rec cve.Record, matched []cve.AssetHit) []cve.Range {
	var out []cve.Range
	for _, a := range p.publisherEntries(rec, matched) {
		for _, r := range a.Ranges {
			if a.DefaultStatus != "affected" && r.ToExcl == "" && r.ToIncl == "" && !strings.ContainsAny(r.From, "<>=") {
				r.ToIncl = r.From
			}
			out = append(out, r)
		}
	}
	return out
}

// publisherEntries returns the publisher's entries for the product that
// matched these assets.
func (p *Pipeline) publisherEntries(rec cve.Record, matched []cve.AssetHit) []cve.Affected {
	var out []cve.Affected
	for _, a := range rec.Affected {
		if slices.ContainsFunc(p.d.Inventory.Lookup(a.Vendor, a.Product), func(asset match.Asset) bool {
			return slices.ContainsFunc(matched, func(h cve.AssetHit) bool { return h.Name == asset.Name })
		}) {
			out = append(out, a)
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
				hits = append(hits, cve.AssetHit{Name: asset.Name, Version: asset.Version, VersionFloor: asset.VersionFloor})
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
		// shortcut: only the first 10 entries are listed, to keep a long
		// affected list from crowding the advisory text; measure before raising it.
		if i == 10 {
			break
		}
		if a.Product == "" || a.Product == "n/a" {
			continue
		}
		fmt.Fprintf(&b, "vendor: %s; product: %s\n", a.Vendor, a.Product)
	}
	return strings.TrimSpace(b.String())
}

// FirstVendor is the publisher-supplied vendor name, used to recognise the
// vendor's own advisory among the references.
func FirstVendor(rec cve.Record) string {
	for _, a := range rec.Affected {
		if a.Vendor != "" && a.Vendor != "n/a" {
			return a.Vendor
		}
	}
	return ""
}

// heldUnder reports whether an asset may be judged on the extracted ranges:
// one the extracted name matches, or one linkNames may ask about under that
// name (the only one whose links take the extracted ranges).
func (p *Pipeline) heldUnder(rec cve.Record, ext cve.Extraction) bool {
	if match.Match(p.d.Inventory, ext).InInventory || len(p.sameName(ext.Product)) > 0 {
		return true
	}
	vendors := []string{ext.Vendor}
	for _, a := range rec.Affected {
		if a.Product == ext.Product {
			vendors = append(vendors, a.Vendor)
		}
	}
	asks, _ := p.d.Inventory.Candidates(vendors, ext.Product)
	return len(asks) > 0
}
