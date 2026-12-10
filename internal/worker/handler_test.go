// Output fan-out table: every result goes to the results topic; an alert only when a CVE becomes P1, whatever its status.
// Malformed input returns a permanent error; a skip produces nothing; a pipeline error is passed on for retry.
// Result JSON round-trips and carries version, prompt_version, input_hash and review_reason.

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"cvetriage/internal/cve"
	"cvetriage/internal/ops"
	"cvetriage/internal/retry"
)

var topics = Topics{Results: "triage.results", Alerts: "triage.alerts"}

func TestOutputs(t *testing.T) {
	for name, c := range map[string]struct {
		priority, previous cve.Priority
		status             cve.Status
		alert              bool
	}{
		"new P1, published":                   {cve.P1, "", cve.StatusPublished, true},
		"raised to P1":                        {cve.P1, cve.P3, cve.StatusPublished, true},
		"P1 waiting for review still alerts":  {cve.P1, "", cve.StatusReview, true},
		"P1 by rules after failed extraction": {cve.P1, cve.P2, cve.StatusExtractionFailed, true},
		"still P1: no second alert":           {cve.P1, cve.P1, cve.StatusPublished, false},
		"P2 published":                        {cve.P2, "", cve.StatusPublished, false},
		"lowered from P1":                     {cve.P2, cve.P1, cve.StatusPublished, false},
		"P3 in review":                        {cve.P3, "", cve.StatusReview, false},
		"low value":                           {cve.P4, "", cve.StatusLowValue, false},
	} {
		res := cve.Result{CVEID: "CVE-2026-10001", Status: c.status, PreviousPriority: c.previous,
			Decision: cve.Decision{Priority: c.priority}}
		out, err := outputs(res, topics)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out[0].Topic != "triage.results" || string(out[0].Key) != "CVE-2026-10001" {
			t.Errorf("%s: first record %s key %q", name, out[0].Topic, out[0].Key)
		}
		if alerted := len(out) == 2; alerted != c.alert {
			t.Errorf("%s: alert sent = %v, want %v", name, alerted, c.alert)
		} else if alerted && (out[1].Topic != "triage.alerts" || string(out[1].Key) != "CVE-2026-10001" || string(out[1].Value) != string(out[0].Value)) {
			t.Errorf("%s: alert record %+v", name, out[1])
		}
	}
}

type fakeRunner struct {
	res  cve.Result
	skip bool
	err  error
	got  cve.Record
}

func (f *fakeRunner) Run(_ context.Context, rec cve.Record) (cve.Result, bool, error) {
	f.got = rec
	return f.res, f.skip, f.err
}

func TestHandle(t *testing.T) {
	in := &kgo.Record{Value: []byte(`{"id":"CVE-2026-10001","description":"A flaw.","version":42}`)}
	ctx := context.Background()

	// Malformed input: permanent, and the pipeline is never called.
	r := &fakeRunner{}
	h := &Handler{Pipeline: r, Topics: topics}
	for _, bad := range []string{`{"id":`, `{"id":"nope","description":"x"}`, `{"id":"CVE-2026-10001"}`} {
		if out, err := h.Handle(ctx, &kgo.Record{Value: []byte(bad)}); !retry.IsPermanent(err) || out != nil || r.got.ID != "" {
			t.Errorf("%s: out %v, err %v; want a permanent error", bad, out, err)
		}
	}

	// A skip produces nothing and is not an error.
	h.Pipeline = &fakeRunner{skip: true}
	if out, err := h.Handle(ctx, in); err != nil || len(out) != 0 {
		t.Errorf("skip: out %v, err %v", out, err)
	}

	// A failed dependency is passed on unmarked, so the consumer retries.
	down := errors.New("model unavailable")
	h.Pipeline = &fakeRunner{err: down}
	if _, err := h.Handle(ctx, in); !errors.Is(err, down) || retry.IsPermanent(err) {
		t.Errorf("pipeline error: %v", err)
	}

	// A result round-trips through the record value.
	want := cve.Result{CVEID: "CVE-2026-10001", Status: cve.StatusReview, ReviewReason: "the second extraction disagreed with the first",
		Decision: cve.Decision{Priority: cve.P1, Confidence: 0.76, DecidedBy: "model", Rationale: "Patch billing-api."},
		Model:    "qwen3.5:4b", PromptVersion: "v2", InputHash: "abc123", Version: 42}
	r = &fakeRunner{res: want}
	h = &Handler{Pipeline: r, Topics: topics, Metrics: ops.NewMetrics(prometheus.NewRegistry())}
	out, err := h.Handle(ctx, in)
	if err != nil || len(out) != 2 || r.got.Version != 42 {
		t.Fatalf("out %d records, err %v, record passed on %+v", len(out), err, r.got)
	}
	var got cve.Result
	if err := json.Unmarshal(out[0].Value, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 42 || got.PromptVersion != "v2" || got.InputHash != "abc123" || got.ReviewReason != want.ReviewReason ||
		got.Decision != want.Decision || got.Status != want.Status {
		t.Errorf("round trip: %+v", got)
	}
	// The field names are the sink's contract (connect/streams/sink_results.yaml).
	var fields map[string]any
	_ = json.Unmarshal(out[0].Value, &fields)
	for _, name := range []string{"cve_id", "decision", "status", "signals", "input_hash", "prompt_version", "version", "triaged_at"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("result JSON lacks %q", name)
		}
	}
}
