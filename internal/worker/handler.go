// Glue between Kafka and the pipeline: Handle parses the record, calls Pipeline.Run and encodes the result.
// outputs: always `triage.results`; also `triage.alerts` when a CVE becomes P1, whatever its status, `fix.proposals` when a fix diff was proposed,
// and `triage.answers` for each model answer the triage added to the shared answer cache.
// Malformed input is a permanent error (dead-lettered at once); a skip produces nothing.
// Per-record lines are Debug; LogSummary writes one Info line a minute with the counts.

package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"cvetriage/internal/cve"
	"cvetriage/internal/ops"
	"cvetriage/internal/retry"
)

// Runner is the triage pipeline, as the handler sees it.
type Runner interface {
	Run(ctx context.Context, rec cve.Record) (res cve.Result, skip bool, err error)
}

// Topics are the output topics.
type Topics struct {
	Results string
	Alerts  string
	Fixes   string
	Answers string
}

// Handler turns one input record into output records.
type Handler struct {
	Pipeline Runner
	Topics   Topics
	Metrics  *ops.Metrics
	Log      *slog.Logger
	// Versions, when set, gives the stored result's version for a CVE (0 when
	// none). A record older than it is skipped before the pipeline runs.
	Versions interface {
		Version(ctx context.Context, id string) (int64, error)
	}
	// Fix, when set, proposes a manifest change for a result (the optional
	// dry-run fix). Nil means the feature is off.
	Fix func(ctx context.Context, res cve.Result) *cve.Fix

	mu                          sync.Mutex // guards the counts below, which LogSummary reads and resets
	skipped, triaged, published int
}

// Handle implements kafka.Handler.
func (h *Handler) Handle(ctx context.Context, in *kgo.Record) ([]*kgo.Record, error) {
	rec, err := cve.ParseRecord(in.Value)
	if err != nil {
		// Retrying cannot fix a record that does not parse.
		return nil, retry.Permanent(err)
	}
	if h.Versions != nil {
		stored, err := h.Versions.Version(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		// The sink's guard (sink_results.yaml: triage.version <= EXCLUDED.version)
		// would drop this result; deciding it here saves the model calls when
		// a lane is replayed from the start. The sink keeps the guard for races.
		if stored > rec.Version {
			h.count(true, false)
			if h.Metrics != nil {
				h.Metrics.StaleSkips.Inc()
			}
			if h.Log != nil {
				h.Log.Debug("older than the stored result, skipped", "cve", rec.ID, "version", rec.Version, "stored", stored)
			}
			return nil, nil
		}
	}
	res, skip, err := h.Pipeline.Run(ctx, rec)
	if err != nil {
		return nil, err
	}
	if skip {
		h.count(true, false)
		if h.Log != nil {
			h.Log.Debug("unchanged, skipped", "cve", rec.ID, "version", rec.Version)
		}
		return nil, nil
	}
	if h.Fix != nil {
		res.Fix = h.Fix(ctx, res)
	}
	if h.Log != nil {
		// One line per record: what was decided and what it cost.
		h.Log.Debug("triaged", "cve", res.CVEID, "version", res.Version, "priority", res.Decision.Priority,
			"status", res.Status, "decided_by", res.Decision.DecidedBy, "failed_checks", res.FailedChecks,
			"model_calls", res.ModelCalls, "model_seconds", res.ModelSeconds, "name_checks_dropped", res.Match.NameChecksDropped, "reason", res.Reason)
	}
	h.count(false, res.Status == cve.StatusPublished)
	if h.Metrics != nil {
		h.Metrics.Results.WithLabelValues(string(res.Status), string(res.Decision.Priority)).Inc()
		for _, d := range res.Sources {
			evidence := d.VendorEvidence
			if evidence == "" {
				evidence = "none"
			}
			h.Metrics.SourceEvidence.WithLabelValues(evidence).Inc()
		}
	}
	res.InputRef = fmt.Sprintf("%s/%d/%d", in.Topic, in.Partition, in.Offset)
	return outputs(res, h.Topics)
}

// outputs decides where a result goes. Every result is written to the
// results topic, keyed by CVE so the compacted topic holds one current state
// per CVE. A result that becomes P1 is also written to the alerts topic,
// which has its own consumer and delivery deadline. That includes a P1 still
// waiting for review or whose extraction failed: those are P1 because the
// rules say an exploited flaw is in something we run, the case that must
// never be silent. A re-triage that leaves a CVE at P1 raises no second
// alert; the updated result is still in the results topic.
//
// The result is always the last record: a stored result makes the replay
// skip the CVE, so every write before it is re-sent on a replay (a possible
// duplicate alert or fix proposal) and never lost.
func outputs(res cve.Result, t Topics) ([]*kgo.Record, error) {
	value, err := json.Marshal(res)
	if err != nil {
		return nil, retry.Permanent(fmt.Errorf("encode result: %w", err))
	}
	key := []byte(res.CVEID)
	var out []*kgo.Record
	if res.Decision.Priority == cve.P1 && res.PreviousPriority != cve.P1 {
		out = append(out, &kgo.Record{Topic: t.Alerts, Key: key, Value: value})
	}
	if res.Fix != nil && t.Fixes != "" {
		// The proposal alone, for whatever applies fixes; the result keeps
		// its own copy for the page.
		fixValue, err := json.Marshal(struct {
			CVEID string `json:"cve_id"`
			*cve.Fix
		}{res.CVEID, res.Fix})
		if err != nil {
			return nil, retry.Permanent(fmt.Errorf("encode fix: %w", err))
		}
		out = append(out, &kgo.Record{Topic: t.Fixes, Key: key, Value: fixValue})
	}
	// Before the result, like the others: a replay that skips the stored
	// result has nothing left to resend, so an answer sent after it could be lost.
	if t.Answers != "" {
		for _, a := range res.Answers {
			v, err := json.Marshal(a)
			if err != nil {
				return nil, retry.Permanent(fmt.Errorf("encode answer: %w", err))
			}
			out = append(out, &kgo.Record{Topic: t.Answers, Key: []byte(a.Kind + "/" + a.Key), Value: v})
		}
	}
	return append(out, &kgo.Record{Topic: t.Results, Key: key, Value: value}), nil
}

// summaryEvery is how often LogSummary writes its line.
// shortcut: one minute is a reading cadence for a person tailing the log, not derived from load; make it a config field if an operator needs another.
const summaryEvery = time.Minute

func (h *Handler) count(skipped, published bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if skipped {
		h.skipped++
		return
	}
	h.triaged++
	if published {
		h.published++
	}
}

// LogSummary logs at Info, once a minute, how many records were skipped,
// triaged and published since the last line, so the per-record lines can
// stay at Debug. A minute with no records logs nothing. It returns when
// ctx ends.
func (h *Handler) LogSummary(ctx context.Context) {
	t := time.NewTicker(summaryEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.logSummary()
		}
	}
}

func (h *Handler) logSummary() {
	h.mu.Lock()
	skipped, triaged, published := h.skipped, h.triaged, h.published
	h.skipped, h.triaged, h.published = 0, 0, 0
	h.mu.Unlock()
	if skipped+triaged > 0 && h.Log != nil {
		h.Log.Info("records handled", "skipped", skipped, "triaged", triaged, "published", published)
	}
}
