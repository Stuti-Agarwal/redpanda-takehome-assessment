// Output fan-out table: every result goes to the results topic; an alert only when a CVE becomes P1, whatever its status.
// Malformed input returns a permanent error; a skip produces nothing; a pipeline error is passed on for retry. Per-record lines are Debug, with one Info summary of the counts.
// Result JSON round-trips and carries version, prompt_version, input_hash and review_reason.

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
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
		// The result is last: once it is stored the CVE counts as done.
		last := out[len(out)-1]
		if last.Topic != "triage.results" || string(last.Key) != "CVE-2026-10001" {
			t.Errorf("%s: last record %s key %q", name, last.Topic, last.Key)
		}
		if alerted := len(out) == 2; alerted != c.alert {
			t.Errorf("%s: alert sent = %v, want %v", name, alerted, c.alert)
		} else if alerted && (out[0].Topic != "triage.alerts" || string(out[0].Key) != "CVE-2026-10001" || string(out[0].Value) != string(last.Value)) {
			t.Errorf("%s: alert record %+v", name, out[0])
		}
	}
}

// A P1 with a fix proposal and a new cached answer: alert, proposal, answer,
// then result. The result
// is last because once it is stored a replay skips the CVE, so a write
// after it would be lost if the worker stopped in between.
func TestOutputsWriteResultLast(t *testing.T) {
	all := Topics{Results: "triage.results", Alerts: "triage.alerts", Fixes: "fix.proposals", Answers: "triage.answers"}
	res := cve.Result{CVEID: "CVE-2026-10001", Decision: cve.Decision{Priority: cve.P1}, Fix: &cve.Fix{Package: "css-what", To: "6.2.2"},
		Answers: []cve.Answer{{Kind: "breaking", Key: "ab12", Model: "m", PromptVersion: "breaking-v3", Value: []byte(`{"breaking":"no"}`)}}}
	out, err := outputs(res, all)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range out {
		got = append(got, r.Topic)
	}
	if strings.Join(got, ", ") != "triage.alerts, fix.proposals, triage.answers, triage.results" || string(out[2].Key) != "breaking/ab12" ||
		!strings.Contains(string(out[2].Value), `"value":{"breaking":"no"}`) || strings.Contains(string(out[3].Value), "ab12") {
		t.Errorf("write order: %v", got)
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
	in := &kgo.Record{Topic: "cve.priority", Partition: 3, Offset: 17, Value: []byte(`{"id":"CVE-2026-10001","description":"A flaw.","version":42}`)}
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
		Decision: cve.Decision{Priority: cve.P1, DecidedBy: "model", Rationale: "Patch billing-api."},
		Model:    "qwen3.5:4b", PromptVersion: "v2", InputHash: "abc123", Version: 42,
		Sources: []cve.Document{{URL: "https://a.example/1", VendorEvidence: cve.EvidenceNVDTag}, {URL: "https://b.example/2"}}}
	r = &fakeRunner{res: want}
	reg := prometheus.NewRegistry()
	h = &Handler{Pipeline: r, Topics: topics, Metrics: ops.NewMetrics(reg)}
	out, err := h.Handle(ctx, in)
	if err != nil || len(out) != 2 || r.got.Version != 42 {
		t.Fatalf("out %d records, err %v, record passed on %+v", len(out), err, r.got)
	}
	// Each page read is counted under its vendor evidence, "none" when it has none.
	mfs, _ := reg.Gather()
	counts := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() == "triage_source_evidence_total" {
			for _, m := range mf.GetMetric() {
				counts[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
			}
		}
	}
	if len(counts) != 2 || counts[cve.EvidenceNVDTag] != 1 || counts["none"] != 1 {
		t.Errorf("source evidence counts %v", counts)
	}
	var got cve.Result
	if err := json.Unmarshal(out[0].Value, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 42 || got.PromptVersion != "v2" || got.InputHash != "abc123" || got.ReviewReason != want.ReviewReason ||
		got.Decision != want.Decision || got.Status != want.Status || got.InputRef != "cve.priority/3/17" {
		t.Errorf("round trip: %+v", got)
	}
	// The field names are the sink's contract (connect/streams/sink_results.yaml).
	var fields map[string]any
	_ = json.Unmarshal(out[0].Value, &fields)
	for _, name := range []string{"cve_id", "decision", "status", "signals", "input_hash", "prompt_version", "version", "triaged_at", "input_ref"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("result JSON lacks %q", name)
		}
	}
}

type fakeVersions struct {
	stored int64
	err    error
}

func (f fakeVersions) Version(context.Context, string) (int64, error) { return f.stored, f.err }

// A lane replayed from the start holds versions older than the stored
// result. The sink would drop their results, so the pipeline, and with it
// every model call, must not run for them, and each one is counted.
func TestHandleSkipsOlderThanStored(t *testing.T) {
	in := &kgo.Record{Value: []byte(`{"id":"CVE-2026-10001","description":"A flaw.","version":42}`)}
	ctx := context.Background()
	down := errors.New("database down")
	for name, c := range map[string]struct {
		v       fakeVersions
		runs    bool
		wantErr error
	}{
		"older than stored": {fakeVersions{stored: 43}, false, nil},
		"equal to stored":   {fakeVersions{stored: 42}, true, nil},
		"newer than stored": {fakeVersions{stored: 41}, true, nil},
		"none stored":       {fakeVersions{}, true, nil},
		"lookup failed":     {fakeVersions{err: down}, false, down},
	} {
		r := &fakeRunner{skip: true}
		reg := prometheus.NewRegistry()
		h := &Handler{Pipeline: r, Topics: topics, Versions: c.v, Metrics: ops.NewMetrics(reg)}
		out, err := h.Handle(ctx, in)
		if !errors.Is(err, c.wantErr) || retry.IsPermanent(err) || out != nil {
			t.Errorf("%s: out %v, err %v; want err %v, retryable", name, out, err, c.wantErr)
		}
		if ran := r.got.ID != ""; ran != c.runs {
			t.Errorf("%s: pipeline ran = %v, want %v", name, ran, c.runs)
		}
		want := 0.0
		if name == "older than stored" {
			want = 1
		}
		if got := counter(t, reg, "triage_records_stale_total"); got != want {
			t.Errorf("%s: triage_records_stale_total = %v, want %v", name, got, want)
		}
		// A stale skip, like the pipeline's own skip, counts in the summary line.
		wantSkipped := 1
		if c.wantErr != nil {
			wantSkipped = 0
		}
		if h.skipped != wantSkipped {
			t.Errorf("%s: summary skipped = %d, want %d", name, h.skipped, wantSkipped)
		}
	}
}

// counter reads a counter without labels from reg.
func counter(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			return mf.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatalf("metric %s not registered", name)
	return 0
}

// The optional fix: a proposal is attached to the result and also written
// to the fix topic; without one the outputs are unchanged.
func TestFixProposalIsAttachedAndPublished(t *testing.T) {
	in := &kgo.Record{Value: []byte(`{"id":"CVE-2026-10001","description":"A flaw.","version":42}`)}
	all := Topics{Results: "triage.results", Alerts: "triage.alerts", Fixes: "fix.proposals"}
	proposal := &cve.Fix{File: "package.json", Package: "css-what", From: "6.1.0", To: "6.2.2", Diff: "--- a/package.json\n"}
	bump := cve.Result{CVEID: "CVE-2026-10001", Decision: cve.Decision{Priority: cve.P3},
		Remediation: &cve.Remediation{Action: cve.ActionBump, From: "6.1.0", To: "6.2.2"}}

	var asked []cve.Result
	h := &Handler{Pipeline: &fakeRunner{res: bump}, Topics: all, Fix: func(_ context.Context, res cve.Result) *cve.Fix {
		asked = append(asked, res)
		if res.Remediation != nil && res.Remediation.Action == cve.ActionBump {
			return proposal
		}
		return nil
	}}
	out, err := h.Handle(context.Background(), in)
	if err != nil || len(out) != 2 || out[0].Topic != "fix.proposals" || string(out[0].Key) != "CVE-2026-10001" {
		t.Fatalf("bump: %d records, err %v", len(out), err)
	}
	var stored cve.Result
	var published struct {
		CVEID string `json:"cve_id"`
		cve.Fix
	}
	if json.Unmarshal(out[1].Value, &stored) != nil || stored.Fix == nil || *stored.Fix != *proposal {
		t.Errorf("the result does not carry the proposal: %s", out[1].Value)
	}
	if json.Unmarshal(out[0].Value, &published) != nil || published.CVEID != "CVE-2026-10001" || published.Fix != *proposal {
		t.Errorf("fix record: %s", out[0].Value)
	}

	// A mitigation has nothing to propose: one record, no "fix" field.
	h.Pipeline = &fakeRunner{res: cve.Result{CVEID: "CVE-2026-10001", Decision: cve.Decision{Priority: cve.P3},
		Remediation: &cve.Remediation{Action: cve.ActionMitigate, From: "6.1.0"}}}
	out, err = h.Handle(context.Background(), in)
	if err != nil || len(out) != 1 || strings.Contains(string(out[0].Value), `"fix"`) || len(asked) != 2 {
		t.Errorf("mitigate: %d records, err %v, value %s", len(out), err, out[0].Value)
	}

	// Feature off (no Fix func): the result is untouched.
	h = &Handler{Pipeline: &fakeRunner{res: bump}, Topics: all}
	if out, err := h.Handle(context.Background(), in); err != nil || len(out) != 1 || strings.Contains(string(out[0].Value), `"fix"`) {
		t.Errorf("off: %d records, err %v", len(out), err)
	}
}

// Per-record lines are Debug; at Info the log has one summary line with
// the counts since the last one, and none for a quiet minute.
func TestSummaryReplacesPerRecordInfoLines(t *testing.T) {
	var buf bytes.Buffer
	h := &Handler{Topics: topics, Log: slog.New(slog.NewTextHandler(&buf, nil))}
	in := &kgo.Record{Value: []byte(`{"id":"CVE-2026-10001","description":"A flaw.","version":42}`)}
	ctx := context.Background()
	for _, r := range []*fakeRunner{
		{skip: true},
		{res: cve.Result{CVEID: "CVE-2026-10001", Status: cve.StatusPublished}},
		{res: cve.Result{CVEID: "CVE-2026-10001", Status: cve.StatusReview}},
	} {
		h.Pipeline = r
		if _, err := h.Handle(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("per-record lines at Info: %s", buf.String())
	}
	h.logSummary()
	h.logSummary()
	if got := strings.TrimSpace(buf.String()); strings.Count(got, "\n") != 0 ||
		!strings.Contains(got, `level=INFO msg="records handled" skipped=1 triaged=2 published=1`) {
		t.Errorf("summary: %q", got)
	}
}
